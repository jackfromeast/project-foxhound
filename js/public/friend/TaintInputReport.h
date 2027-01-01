/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: the engine side of input reports. An input report records a read
 * of an attacker-controllable input by page script: the input, the key the
 * page asked for, whether it was present, and the page frame that read it.
 * Gecko keeps the records per global and delivers them as __inputreport
 * events (dom/tainting/InputReport.h). See taint/docs/InputReports.md.
 */

#ifndef js_friend_TaintInputReport_h
#define js_friend_TaintInputReport_h

#include "mozilla/Attributes.h"
#include "mozilla/FunctionRef.h"
#include "mozilla/HashFunctions.h"
#include "mozilla/Maybe.h"
#include "mozilla/Span.h"

#include <stddef.h>
#include <stdint.h>

#include "jstypes.h"

#include "js/Id.h"
#include "js/RootingAPI.h"
#include "js/TypeDecls.h"
#include "js/Value.h"

class StringTaint;
class TaintFlow;
class TaintLocation;

namespace JS {

// The tier of the frame that read an input.
enum class InputReadTier : uint8_t {
  Interpreter,
  BaselineInterpreter,
  Baseline,
  Ion,
  Wasm,
};

// The page frame that read an input: the innermost frame whose script is not
// self-hosted, the frame whose location a taint operation records.
struct InputReadSite {
  // The site key. For a script frame: the id of its ScriptSource, the source
  // offset of its script and the offset of its pc. For a wasm frame, whose
  // sourceId is 0: the line and column of the frame in sourceStart and
  // pcOffset.
  uint32_t sourceId = 0;
  uint32_t sourceStart = 0;
  uint32_t pcOffset = 0;
  InputReadTier tier = InputReadTier::Interpreter;
  // The realm of the frame, which is the reader's realm even when the input
  // was read through a cross-compartment wrapper.
  JS::Realm* realm = nullptr;
  // Whether the debugger introduced the frame's script, directly or through an
  // eval or Function in debugger code. Playwright runs its init scripts and
  // page.evaluate this way, and DevTools its console input.
  bool introducedByDebugger = false;
  // The file name of the frame's script. Valid until the next GC.
  const char* filename = nullptr;
};

// Finds the reading frame. Returns false when there is no frame with a script
// that is not self-hosted. Never GCs.
extern JS_PUBLIC_API bool GetInputReadSite(JSContext* cx, InputReadSite* site);

// A hash of the innermost |frames| frames of page code, which costs a small
// part of what ForEachInputReadCaller does. One that is known tells that the
// places are known too. A new one tells nothing, since a function that is
// compiled anew gives new ones. As it is a hash, two stacks can share one.
// |reader| gets the realm of the innermost of these frames, or null when there
// is none. Never GCs.
extern JS_PUBLIC_API uint32_t HashOfPageStack(JSContext* cx, size_t frames,
                                              JS::Realm** reader = nullptr);

// A frame below the one that reads.
struct InputReadCaller {
  const InputReadSite& site;
  // Of the name of its function, or 0 when it is none. Two functions of one
  // site can have names of their own, as in {[name]() {}}, and a script can
  // begin where its first function does.
  uint32_t functionHash;
  // Gives its place, which costs many times what the site does.
  mozilla::FunctionRef<TaintLocation()> location;
};

// Calls |tell| for up to |max| frames below the frame of GetInputReadSite, the
// nearest first. With |withOutermost| the last one is the outermost frame,
// whatever stands between. Left out are self-hosted frames, those of the
// debugger, and those whose principals the reading frame does not subsume. Runs
// no code of the page, and |tell| may not run any either.
extern JS_PUBLIC_API void ForEachInputReadCaller(
    JSContext* cx, size_t max, bool withOutermost,
    mozilla::FunctionRef<void(const InputReadCaller&)> tell);

// Tells the texts that one place reads apart. Page code can read a long text
// again for each of its characters, so of a text past the limit only the two
// ends and the length count.
template <typename CharT>
uint32_t HashInputText(const CharT* chars, size_t length) {
  constexpr size_t kLimit = 4096;
  if (length <= kLimit) {
    return mozilla::HashBytes(chars, length * sizeof(CharT));
  }
  constexpr size_t kEnd = kLimit / 2;
  return mozilla::AddToHash(
      mozilla::HashBytes(chars, kEnd * sizeof(CharT)),
      mozilla::HashBytes(chars + length - kEnd, kEnd * sizeof(CharT)), length);
}

// The object, Map or Set of a lookup record. Two of them with the same name,
// first names and number of names have the same hash.
class InputTable {
 public:
  uint32_t total() const { return total_; }
  uint32_t hash() const { return hash_; }

  // Gives the name of the table's constructor and its first names, each a
  // string or an index. An embedder asks only when it keeps the record. Runs no
  // code of the page. Returns false with an exception pending when it finds no
  // memory.
  virtual bool describe(JSContext* cx, JS::MutableHandle<JSString*> constructor,
                        JS::MutableHandleIdVector names) const = 0;

 protected:
  ~InputTable() = default;

  uint32_t total_ = 0;
  uint32_t hash_ = 0;
};

// A record made inside the engine. Gecko's own sources build their records
// directly. The strings are static, the key is copied by the callback.
struct InputRecord {
  const char* kind = nullptr;
  const char* source = nullptr;
  const char* operation = nullptr;
  // Of a comparison of two objects, one of which can be a window: both, as
  // rooted locations. It has none of the fields of a text.
  JSObject* const* leftObject = nullptr;
  JSObject* const* rightObject = nullptr;
  // A number for the code that compares them, or 0 when it is not at hand.
  uint64_t place = 0;
  const char16_t* key = nullptr;
  size_t keyLength = 0;
  bool hasKey = false;
  bool present = false;
  // The position that code gave to a search, as |text.indexOf(key, position)|,
  // when the answer can be another one for the whole text.
  mozilla::Maybe<uint32_t> position;
  uint32_t taintSourceMask = 0;
  // kCompareOnlySourceMask when the input carries a compare-only source, such
  // as MessageEvent.origin.
  uint32_t compareOnlySourceMask = 0;
  // The taint of the input, and of a needle that is an input too. It tells the
  // step that the text came out of, which costs a walk through the flow, so
  // only what is told asks for it. A part of the text, and valid until the next
  // GC.
  const StringTaint* taint = nullptr;
  const StringTaint* otherTaint = nullptr;
  // How long the texts with these taints are.
  uint32_t textLength = 0;
  uint32_t otherTextLength = 0;
  // Of a property whose value has no taint: the number of the step of the text
  // or the message that its object came out of, or 0.
  uint32_t lastStep = 0;
  // CollectSenders of the input, and of a needle that is an input too.
  uint32_t senders = 0;
  // Of a property whose value has no taint: a flow of the text or the message
  // that its object came out of, or null.
  const TaintFlow* objectFlow = nullptr;
  const char16_t* value = nullptr;
  size_t valueLength = 0;
  // Where |value| begins in its text.
  size_t valueBegin = 0;
  // HashInputText of the text of which |value| is a part.
  uint32_t valueHash = 0;
  // Of a compare record whose needle is an input too: all sources of the needle.
  // It has no key, except for the origin of a message (vm/InputCompare.cpp), but
  // what the fields of |value| say of the input. A needle with cookie taint has
  // no text.
  uint32_t otherSourceMask = 0;
  const char16_t* otherValue = nullptr;
  size_t otherValueLength = 0;
  size_t otherValueBegin = 0;
  uint32_t otherValueHash = 0;
  const char* valueTag = nullptr;
  uint64_t markId = 0;
  const char* via = nullptr;
  // Of a property record: whether an attacker can have chosen a name of the
  // object.
  bool inputNames = false;
  // The flags of a RegExp needle, as RegExp.prototype.flags gives them.
  const char* flags = nullptr;
  // "number" for a compare record whose needle is a number.
  const char* needleType = nullptr;
  // The error of a throw record as String(error) gives it, in UTF-8.
  const char* error = nullptr;
  // Of a lookup record.
  const InputTable* table = nullptr;
  // Where the page read the origin of a message, when the record is of one. It
  // belongs to the taint of the text that is compared or looked up, which
  // whoever reports the record keeps rooted.
  const TaintLocation* originSite = nullptr;
  // What GetInputReadSite gives, when the engine has read it already.
  const InputReadSite* site = nullptr;
};

// A lookup of a name that others than the page can supply. Either no object had
// it, or something did that an element or a frame is, or comes before.
struct NameLookup {
  NameLookup(JS::HandleValue object, JS::HandleId id)
      : object(object), id(id) {}

  // How the page asked. "Call" is a function of the engine or of the browser
  // that asked for the name when the page called it.
  const char* operation = nullptr;
  InputReadSite site;
  // The object that was asked, or a primitive.
  const JS::HandleValue object;
  // The name, void for a loop over the names of |object|.
  const JS::HandleId id;
  bool hasKey = false;
  // The start of its characters.
  mozilla::Span<const char16_t> key;
  // The class of |object|, as in lookup records.
  mozilla::Span<const char16_t> table;
  bool isFound = false;
  // "PropertyDescriptor" for a field of one, which many places ask for, or
  // null.
  const char* options = nullptr;
  // "element" or "frame" when one of these had the name.
  const char* answeredBy = nullptr;
  // Tells it from other lookups, for knowsNameLookup.
  uint64_t hash = 0;
};

// A flow into a sink.
struct TaintReport {
  JS::Handle<JSString*> str;
  const char* sink;
  // The stack at the sink, or null.
  JS::Handle<JSObject*> stack;
  // What Date.now() gives at the sink.
  double timestamp;
  // Whether the stack may lack who registered its outermost function.
  bool isStackCut;
};

struct InputReportCallbacks {
  // Takes a record made inside the engine.
  void (*report)(JSContext* cx, const InputRecord& record);
  // Tells the page of a flow, within an AutoTaintReportDispatch, and gives the
  // object that it told. Returns false when it told nothing, maybe with an
  // exception pending. May be null.
  bool (*reportTaint)(JSContext* cx, const TaintReport& report,
                      JS::MutableHandle<JS::Value> detail);
  // Takes a lookup of a name that others can supply. May be null.
  void (*reportNameLookup)(JSContext* cx, const NameLookup& lookup);
  // Whether a lookup by code of |reader| with this hash was reported before.
  // May be null. Never GCs.
  bool (*knowsNameLookup)(JSContext* cx, Realm* reader, uint64_t hash);
  // Whether elements are asked for a name of |obj| before its own names are, as
  // on a document or a form. May be null. Never GCs.
  bool (*isAnsweredByElements)(JSObject* obj);
};

// Installs the callbacks of the context. They must outlive it.
extern JS_PUBLIC_API void SetInputReportCallbacks(
    JSContext* cx, const InputReportCallbacks* callbacks);

extern JS_PUBLIC_API const InputReportCallbacks* GetInputReportCallbacks(
    JSContext* cx);

// Hands a record to the context's callbacks, if any.
extern JS_PUBLIC_API void ReportInputRecord(JSContext* cx,
                                            const InputRecord& record);

// Says that code of |realm| has read the source of a message. From then on its
// comparisons of two objects, one of which can be a window, are reported. Before
// that they cost compiled code nothing.
extern JS_PUBLIC_API void NoteMessageSourceRead(JSContext* cx, Realm* realm);

// Whether a taint or input report is being dispatched on this context. Reads
// made meanwhile, by a listener, are not recorded, so that a report never feeds
// itself. A flow is still reported, but not within two reports, see
// JS_ReportTaintSink.
extern JS_PUBLIC_API bool IsInTaintReportDispatch(JSContext* cx);

class MOZ_RAII JS_PUBLIC_API AutoTaintReportDispatch {
  JSContext* cx_;

 public:
  explicit AutoTaintReportDispatch(JSContext* cx);
  ~AutoTaintReportDispatch();
};

// Mirrors tainting.active && tainting.input_report.enabled &&
// tainting.input_objects.enabled into SpiderMonkey via a relaxed atomic.
extern JS_PUBLIC_API void SetInputObjectsEnabled(bool enabled);
extern JS_PUBLIC_API bool GetInputObjectsEnabled();

// Mirrors tainting.active && tainting.input_report.enabled &&
// tainting.input_comparisons.enabled: comparisons and searches on
// attacker-tainted strings are recorded as kind "compare". Turning it on needs
// FlushJITAndCachesForInputObjects, so that JIT code gets the taint checks.
extern JS_PUBLIC_API void SetInputComparisonsEnabled(bool enabled);
extern JS_PUBLIC_API bool GetInputComparisonsEnabled();

// Mirrors tainting.active && tainting.input_report.enabled &&
// tainting.input_lookups.enabled: a lookup of an attacker-tainted string in an
// object, a Map or a Set is recorded as kind "lookup". Turning it on needs
// FlushJITAndCachesForInputObjects, as for comparisons.
extern JS_PUBLIC_API void SetInputLookupsEnabled(bool enabled);
extern JS_PUBLIC_API bool GetInputLookupsEnabled();

// Mirrors tainting.input_comparisons.cookies: a comparison, a string search or
// a lookup whose input carries only cookie taint is recorded too. A RegExp run
// is not, because its source carries no taint.
extern JS_PUBLIC_API void SetInputCompareCookies(bool enabled);
extern JS_PUBLIC_API bool GetInputCompareCookies();

// Mirrors tainting.active && tainting.input_report.enabled &&
// tainting.undefined_property_lookups.enabled: a lookup that finds nothing up
// to the Object.prototype of the page is recorded, on every object. Turning it
// on needs FlushJITAndCachesForInputObjects, so that no stub or cache keeps the
// answer.
extern JS_PUBLIC_API void SetUndefinedLookupsEnabled(bool enabled);
extern JS_PUBLIC_API bool GetUndefinedLookupsEnabled();

// Mirrors tainting.active && tainting.input_report.enabled &&
// tainting.dom_clobbering_properties.enabled: a lookup that an element or a
// frame answers, or could answer, is recorded. Turning it on needs
// FlushJITAndCachesForInputObjects as well.
extern JS_PUBLIC_API void SetClobberingLookupsEnabled(bool enabled);
extern JS_PUBLIC_API bool GetClobberingLookupsEnabled();

// For the lookups of the browser's own objects. The first says that |object|
// has no name |id| and that it asked its prototypes too, the second that it
// has, and that an element or a frame answered (|answeredBy|), or something
// else that these come before (null). Call them only while such lookups are
// recorded. They never throw and run no code of the page.
extern JS_PUBLIC_API void ReportUndefinedName(JSContext* cx,
                                              HandleObject object, HandleId id);
extern JS_PUBLIC_API void ReportFoundName(JSContext* cx, HandleObject object,
                                          HandleId id, const char* answeredBy);

// Discards JIT code, megamorphic property caches, and per-realm plain-object
// assign caches after input-object tracking transitions from off to on.
extern JS_PUBLIC_API void FlushJITAndCachesForInputObjects(JSContext* cx);

// Drains the count of objects skipped in |zone| due to the per-zone mark cap.
extern JS_PUBLIC_API uint32_t TakeDroppedZoneMarkCount(JS::Zone* zone);

// Drains the count of objects in |zone| with more names of inputs than an
// object keeps, so that each of their names counts as one of an input.
extern JS_PUBLIC_API uint32_t TakeFullInputNamesCount(JS::Zone* zone);

// Whether an input can have written a name of |obj|, whose ids carry no taint.
extern JS_PUBLIC_API bool HasInputNames(JSObject* obj);

// Puts the name |id| of |obj| with its taint into |name|, when an input wrote
// it.
extern JS_PUBLIC_API bool AddTaintOfInputName(JSContext* cx, HandleObject obj,
                                              HandleId id,
                                              MutableHandleValue name);

// For the list of names that |proxy|, an object of the DOM such as a storage,
// makes now: forgets the names of the last list, and notes a |name| that an
// input wrote. The page then gets it with its taint.
extern JS_PUBLIC_API void ForgetInputNamesOfProxy(JSObject* proxy);
extern JS_PUBLIC_API bool NoteInputNameOfProxy(JSContext* cx,
                                               HandleObject proxy,
                                               HandleString name);

}  // namespace JS

#endif  // js_friend_TaintInputReport_h
