/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef vm_InputObject_h
#define vm_InputObject_h

#include "mozilla/Assertions.h"
#include "mozilla/Attributes.h"
#include "mozilla/HashFunctions.h"
#include "mozilla/Likely.h"
#include "mozilla/Maybe.h"
#include "mozilla/RefPtr.h"
#include "mozilla/Span.h"

#include <bitset>
#include <stddef.h>
#include <stdint.h>
#include <utility>

#include "jstaint.h"
#include "Taint.h"
#include "gc/AllocKind.h"
#include "gc/Policy.h"
#include "js/AllocPolicy.h"
#include "js/GCPolicyAPI.h"
#include "js/RefCounted.h"
#include "js/RootingAPI.h"
#include "js/Vector.h"
#include "vm/JSObject.h"
#include "vm/ObjectFlags.h"
#include "vm/StringType.h"
#include "vm/WeakObjectTable.h"

namespace js {

class PlainObject;

// AttackerSourceBit searches a list of names when it is called at run time, so
// code that runs often compares with constants.
inline constexpr uint32_t kReflectionSourceMask =
    AttackerSourceBit("server.reflection");
static_assert(kReflectionSourceMask != 0u);

// A zone marks so many objects that only hold an input as a value, or whose
// names come out of a cookie or the storage, such as the rows of a cache.
inline constexpr uint32_t kMaxMarkedObjectsPerZone = 4096;
// Behind them there is as much room for objects with a key that an attacker can
// have chosen now, such as a parsed query or a message, and for objects with a
// value that a server wrote back: when that is the query as the server parsed it,
// its names have no taint, and only what code asks for in vain tells that it is
// a query.
inline constexpr uint32_t kMaxInputKeyObjectsPerZone =
    2 * kMaxMarkedObjectsPerZone;

enum class InputMarkVia : uint8_t {
  Key,
  Value,
  JsonParse,
  ObjectAssign,
  Spread,
  MessageEvent,
  Clone,
  MapKey,
  MapValue,
  SetValue,
  SetCopy,
  Proto,
};

const char* InputMarkViaName(InputMarkVia via);

// A name as the table below knows it.
struct InputNameText {
  mozilla::HashNumber hash;
  uint32_t length;

  static InputNameText of(const JSLinearString* name);
  // Of a string or an index.
  static InputNameText of(PropertyKey id);

  bool operator==(const InputNameText& other) const {
    return hash == other.hash && length == other.length;
  }
};

// The names of an object, or the strings among the keys of a Map or the items
// of a Set, that an input wrote, each with the characters that it wrote. Copies
// of the object share this.
class InputNames : public AtomicRefCounted<InputNames> {
 public:
  // An object with more names of inputs keeps none of them
  // (InputObjectMetadata::areNamesFull).
  static constexpr size_t MaxNames = 256;
  static constexpr size_t MaxInputs = 32;
  // What an input wrote behind so many parts of a name belongs to the last one.
  static constexpr size_t MaxParts = 32;

  // Characters of a name that came out of one input.
  struct Part {
    uint32_t begin;
    uint32_t end;
    uint32_t input;
  };

  struct Name {
    InputNameText text;
    uint32_t firstPart;
    uint32_t partCount;
  };

  // Of one name with |taint|, or null when no input wrote any of it.
  static RefPtr<InputNames> of(const InputNameText& name,
                               const StringTaint& taint);

  // |names| for a change, which other objects do not see. Null when there is no
  // memory.
  static InputNames* writable(RefPtr<InputNames>& names);

  // Those of |names| whose place |wanted| has, or null when there is no memory.
  using Places = std::bitset<MaxNames>;
  static RefPtr<InputNames> someOf(const InputNames& names,
                                   const Places& wanted);

  // Add names that the object got now, in the place of equal ones that it had
  // before. False when there is no room.
  [[nodiscard]] bool add(const InputNameText& name, const StringTaint& taint);
  [[nodiscard]] bool add(const InputNames& more);
  // Adds a name that is not in the list.
  [[nodiscard]] bool append(const InputNameText& name,
                            const StringTaint& taint);
  // The same for many names, all of which are of |flow|.
  [[nodiscard]] bool appendAll(mozilla::Span<const InputNameText> names,
                               const TaintFlow& flow);

  void remove(const InputNameText& name);

  const Name* find(const InputNameText& name) const;
  mozilla::Span<const Name> names() const {
    return {names_.begin(), names_.length()};
  }
  mozilla::Span<const Part> partsOf(const Name& name) const {
    return {parts_.begin() + name.firstPart, name.partCount};
  }
  // By the place that a part tells.
  mozilla::Span<const TaintFlow> inputs() const {
    return {inputs_.begin(), inputs_.length()};
  }

  // Of all names.
  uint32_t sources() const { return sources_; }
  // The first flow, or the first of a secret, which no record shows.
  const TaintFlow& flow() const;

 private:
  [[nodiscard]] bool addPart(size_t firstPart, uint32_t begin, uint32_t end,
                             const TaintFlow& flow);
  // The place of the flow in inputs_ that has the sources of |flow|.
  mozilla::Maybe<uint32_t> noteInput(const TaintFlow& flow);

  uint32_t sources_ = 0;
  Vector<TaintFlow, 1, SystemAllocPolicy> inputs_;
  Vector<Name, 1, SystemAllocPolicy> names_;
  Vector<Part, 1, SystemAllocPolicy> parts_;
};

struct InputObjectMetadata {
  uint64_t markId = 0;
  uint32_t taintSourceMask = 0;
  InputMarkVia via = InputMarkVia::Key;
  // Whether an attacker can have chosen a key. The keys of an object that only
  // holds an input as a value are words of the page.
  bool hasInputKey = false;
  // Whether that can be each key, as in a message or a parsed text. A key that
  // |names| does not have then has representativeFlow, and else no taint.
  bool isEveryKeyInput = false;
  // Whether |names| had no room any more.
  bool areNamesFull = false;
  // The number of the step of the text or the message that gave the object all
  // its keys, or 0 when nobody knows it or code put them together. The flows of
  // |names| do not tell it, since two inputs of one source share one there.
  uint32_t wholeStep = 0;
  // TaintNode::sender of that text or message, or 0.
  uint8_t sender = 0;
  TaintFlow representativeFlow;
  // That of a number or a boolean in it which JSON.parse read out of a cookie, or
  // none. These carry no taint themselves.
  TaintFlow flowOfNumbers;
  // The keys whose flow is known, or null.
  RefPtr<InputNames> names;

  // Notes that |flow| can have chosen each key.
  void addEveryKey(const TaintFlow& flow) { addFlow(flow, true, true); }
  // Adds a key that an input wrote. One that is not |isNew| stays that of
  // whoever wrote it before.
  void addKey(JS::Zone* zone, const InputNameText& key,
              const StringTaint& taint, bool isNew);
  void addValue(const StringTaint& taint);
  void add(JS::Zone* zone, const InputObjectMetadata& more);
  // Leaves out which keys an input wrote, for an object that has none of them.
  void forgetKeys();
  // Counts each key as one of an input, when there is no room for |names|.
  void dropNames(JS::Zone* zone);
  // Takes |flow| for representativeFlow when it is the first of a secret, which
  // no record shows.
  void preferSecret(const TaintFlow& flow);

 private:
  void addFlow(const TaintFlow& flow, bool ofKey, bool ofEveryKey);
  // Whether representativeFlow does not tell a key with |sources|.
  bool needsNames(uint32_t sources) const;
};

}  // namespace js

namespace JS {

template <>
struct GCPolicy<js::InputObjectMetadata>
    : public IgnoreGCPolicy<js::InputObjectMetadata> {};

}  // namespace JS

namespace js {

// Of the objects that carry ObjectFlag::IsInputObject.
using InputObjectMetadataMap = WeakObjectTable<InputObjectMetadata>;

// Returns true for objects eligible to carry ObjectFlag::IsInputObject:
// PlainObject, MapObject, and SetObject (excluding unmarked prototypes,
// GlobalObject, ArrayObject, ProxyObject, DOM objects, and iterators).
bool IsMarkableInputObject(const JSObject* obj);

// Whether an attacker can have chosen a name of |obj|, which carries a mark.
bool HasInputKey(JSObject* obj);

// Notes the marked object |cur| of a chain of prototypes. Of several |marked|
// becomes the first whose names an attacker can have chosen, or else the first.
template <typename MarkedT>
void NoteInputObjectOfChain(MarkedT& marked, JSObject* cur) {
  MOZ_ASSERT(cur->hasFlag(ObjectFlag::IsInputObject));
  if (!marked || (!HasInputKey(marked) && HasInputKey(cur))) {
    marked = cur;
  }
}

inline JSObject* FindInputObjectOnProtoChain(JSObject* obj) {
  JSObject* marked = nullptr;
  for (JSObject* cur = obj; cur; cur = cur->staticPrototype()) {
    if (MOZ_UNLIKELY(cur->hasFlag(ObjectFlag::IsInputObject))) {
      NoteInputObjectOfChain(marked, cur);
    }
    if (cur->hasDynamicPrototype()) {
      break;
    }
  }
  return marked;
}

inline bool HasInputObjectOnProtoChain(const JSObject* obj) {
  for (const JSObject* cur = obj; cur;) {
    if (MOZ_UNLIKELY(cur->hasFlag(ObjectFlag::IsInputObject))) {
      return true;
    }
    if (cur->hasDynamicPrototype()) {
      return false;
    }
    cur = cur->staticPrototype();
  }
  return false;
}

// Unwraps static wrappers (CCWs) and same-compartment scripted proxies to find
// an underlying marked input object for propagation. Returns nullptr if a
// security wrapper blocks unwrapping.
JSObject* UnwrapInputObjectSource(JSObject* src);

// Gives |obj| the |mark|, or adds it to the one that |obj| has. A mark without
// an ID gets one of its own.
bool MarkInputObject(JSContext* cx, HandleObject obj,
                     InputObjectMetadata&& mark);

// Marks |obj| with |flow|. When |via| tells of keys, an attacker can have
// chosen each of them.
bool MaybeMarkInputObject(JSContext* cx, HandleObject obj,
                          uint32_t attackerSourceMask, const TaintFlow& flow,
                          InputMarkVia via);

// When |via| tells of a key, |isNewKey| says whether |obj| got it now.
bool MaybeMarkInputObjectFromStringSlow(JSContext* cx, HandleObject obj,
                                        JSString* str, InputMarkVia via,
                                        bool isNewKey);

inline bool MaybeMarkInputObjectFromString(JSContext* cx, HandleObject obj,
                                           JSString* str, InputMarkVia via,
                                           bool isNewKey = true) {
  if (MOZ_LIKELY(!InputObjectsEnabled() || !str || !str->isTainted())) {
    return true;
  }
  return MaybeMarkInputObjectFromStringSlow(cx, obj, str, via, isNewKey);
}

inline bool MaybeMarkInputObjectFromValue(JSContext* cx, HandleObject obj,
                                          const Value& v, InputMarkVia via,
                                          bool isNewKey = true) {
  if (MOZ_LIKELY(!InputObjectsEnabled() || !v.isString())) {
    return true;
  }
  return MaybeMarkInputObjectFromString(cx, obj, v.toString(), via, isNewKey);
}

// Whether |v| can be an input that a mark tells of.
inline bool IsTaintedText(const Value& v) {
  return MOZ_UNLIKELY(v.isString() && v.toString()->isTainted());
}

// Adds a key or a value of an object that is being made to its |mark|.
void AccumulateInputKey(JSContext* cx, JSString* key, bool isNew,
                        mozilla::Maybe<InputObjectMetadata>* mark);
void AccumulateInputValue(JSString* value,
                          mozilla::Maybe<InputObjectMetadata>* mark);

// For the |key| that the Map or Set |obj|, which has a mark, has no more, and
// for all of its keys.
void ForgetInputKey(JSObject* obj, const Value& key);
void ForgetInputKeys(JSObject* obj);

// Gives |dst| the mark of |src|. The names of |src| that an input wrote come
// with it only when |withNames|: |dst| can have none of these, or got each of
// them with its taint.
bool PropagateInputObjectMark(JSContext* cx, HandleObject dst, HandleObject src,
                              InputMarkVia via,
                              bool adoptSourceIdentity = false,
                              bool withNames = false);

// The mark that |dst| gets when the names of |src| but those of |excluded| are
// copied to it. It is made before that, because a name that |dst| has already
// stays that of whoever wrote it first.
class MOZ_STACK_CLASS InputMarkOfCopy {
 public:
  InputMarkOfCopy(JSContext* cx, JSObject* dst, JSObject* src,
                  JSObject* excluded = nullptr) {
    if (MOZ_UNLIKELY(InputObjectsEnabled())) {
      find(cx, dst, src, excluded);
    }
  }

  // Marks |dst|, which has the names now. Without |withNames| the copy has
  // marked it for each of them itself.
  bool finish(JSContext* cx, HandleObject dst, InputMarkVia via,
              bool withNames = true) {
    if (MOZ_LIKELY(!mark_)) {
      return true;
    }
    if (!withNames) {
      mark_->forgetKeys();
    }
    return finishSlow(cx, dst, via);
  }

 private:
  void find(JSContext* cx, JSObject* dst, JSObject* src, JSObject* excluded);
  // Of the names that an input wrote, those that |dst| gets.
  void takeNames(JSContext* cx, JSObject* dst, NativeObject* src,
                 JSObject* excluded);
  // Whether all names of the list are among those that a copy of |src| gets. It
  // can say no when they are, in another order.
  static bool hasAllNamesInOrder(NativeObject* src, const InputNames& names);
  bool finishSlow(JSContext* cx, HandleObject dst, InputMarkVia via) const;

  mozilla::Maybe<InputObjectMetadata> mark_;
  bool dstWasMarked_;
};

TaintFlow SyntheticFlowForAttackerMask(uint32_t mask);

// The flow of an input that can have chosen each name of |obj|, if there is
// one.
bool LookupFlowOfEveryKey(JSObject* obj, TaintFlow* outFlow);

// The taint of the names that a listing of an object gives, such as
// Object.keys. Each flow gets the step of the listing once, when the first name
// has it.
class InputNameTaints {
 public:
  // Without an |operation| no flow gets a step.
  // Of an object in |zone|, with its |meta|.
  InputNameTaints(JS::Zone* zone, const InputObjectMetadata& meta,
                  const char* operation, bool knownOnly = false);

  // Empty for a name of the page.
  SafeStringTaint taintOf(const InputNameText& name);

 private:
  struct ListedFlow {
    TaintFlow flow;
    bool hasStep = false;
  };
  const TaintFlow& listed(ListedFlow& listed);

  // That of each name that names_ does not have, if any.
  ListedFlow everyName_;
  RefPtr<InputNames> names_;
  // Those of names_.
  Vector<ListedFlow, 2, SystemAllocPolicy> inputs_;
  const char* operation_;
  SharedTaintOperation step_;
};

// The same for |obj| when an attacker can have chosen some of its names. An
// object without a mark has none, and most listings are of such objects.
// With |knownOnly| only the names whose own flow is known count.
bool LookupInputNames(JSObject* obj, mozilla::Maybe<InputNameTaints>* outTaints,
                      const char* operation, bool knownOnly = false);

// The same for the list that Object.keys and for...in share. A loop with
// for...in lists the names of the prototypes too.
class InputNamesOfListing {
 public:
  explicit InputNamesOfListing(bool ofOwnNames) : ofOwnNames_(ofOwnNames) {}

  // Makes one when |obj|, or one of its prototypes, has a mark.
  static void find(JSObject* obj, bool ofOwnNames,
                   mozilla::Maybe<InputNamesOfListing>* out);

  // Of the name |id| in the list of |obj|, which stays the same object.
  SafeStringTaint taintOf(JSContext* cx, JSObject* obj, PropertyKey id);

 private:
  const bool ofOwnNames_;
  // Of the object that has the last name, by its place in the chain.
  mozilla::Maybe<InputNameTaints> taints_;
  size_t depth_ = SIZE_MAX;
};

// The flow of a cookie that |obj| got as a key or a value, if it got one. When
// JSON.parse read a number in it out of a cookie, it gives true and the flow of
// that number.
bool LookupCookieFlow(JSObject* obj, TaintFlow* outFlow);

// Whether |value| is a text that came out of a cookie, which no record shows.
inline bool IsCookieText(const Value& value) {
  return MOZ_UNLIKELY(value.isString() && value.toString()->isTainted()) &&
         (CollectAttackerSourceMask(value.toString()->taint()) &
          kSecretAttackerSourceMask) != 0u;
}

// |name| as the page gets it: a copy with |taint|, or |name| itself when there
// is none.
JSLinearString* NameWithTaint(JSContext* cx, Handle<JSLinearString*> name,
                              const StringTaint& taint,
                              gc::Heap heap = gc::Heap::Default);

// Puts a copy with its taint in the place of the string |name| of a listing,
// when an input wrote it.
bool AddTaintOfName(JSContext* cx, MutableHandleValue name,
                    InputNameTaints& taints);

// Whether the page's key |argument| can be one of an input, which an object can
// give.
inline bool CanBeInputKey(const Value& argument) {
  return argument.isObject() || IsTaintedText(argument);
}

// Makes the |id| of a key that the page writes. |outMark| is for
// MarkInputObjectOfWrite, if there is one. |target| is the object that gets the
// key, or a proxy in front of it, or null when there is none.
bool ToPropertyKeyOfWrite(JSContext* cx, HandleValue argument,
                          HandleObject target, MutableHandleId id,
                          mozilla::Maybe<InputObjectMetadata>* outMark);

// The object that |obj| is or, as a proxy of the page, stands in front of.
JSObject* ObjectBehindProxy(JSObject* obj);

// The object that a write with |receiver| makes a new name on, as above.
inline JSObject* TargetOfWrite(const Value& receiver) {
  return receiver.isObject() ? &receiver.toObject() : nullptr;
}

// Marks |target|, or the object behind it when it has the name |id| now.
bool MarkInputObjectOfWrite(JSContext* cx, JSObject* target, PropertyKey id,
                            InputObjectMetadata&& mark);

}  // namespace js

#endif /* vm_InputObject_h */
