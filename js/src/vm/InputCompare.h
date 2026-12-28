/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: comparison and lookup records. A page that compares or searches a
 * string tainted by an attacker source reveals the needle it looks for, and one
 * that looks such a string up in an object, a Map or a Set reveals the names
 * that it accepts. The record points of every tier call the functions below,
 * which hand a record of kind "compare" or "lookup" to the embedder
 * (js/friend/TaintInputReport.h). See taint/docs/InputReports.md.
 */

#ifndef vm_InputCompare_h
#define vm_InputCompare_h

#include "mozilla/Likely.h"
#include "mozilla/Maybe.h"

#include <stdint.h>

#include "jstaint.h"
#include "js/CallArgs.h"
#include "js/RootingAPI.h"
#include "js/TypeDecls.h"
#include "js/Value.h"
#include "vm/InputObject.h"
#include "vm/JSContext.h"
#include "vm/Opcodes.h"
#include "vm/StringType.h"

namespace js {

class RegExpObject;

// The operation of a record. Each value also decides which self-hosted
// frames may stand between the record point and the page frame.
enum class InputCompareOp : uint8_t {
  StrictEq,
  StrictNe,
  Eq,
  Ne,
  ObjectIs,
  ArrayIncludes,
  ArrayIndexOf,
  ArrayLastIndexOf,
};

// The String.prototype search a record point serves. The record's operation
// can differ: an indexOf made by String.prototype.replace records "replace".
enum class InputSearch : uint8_t {
  Includes,
  IndexOf,
  LastIndexOf,
  StartsWith,
  EndsWith,
  FlatSearch,
  FlatMatch,
  Replace,
  ReplaceAll,
  Split,
};

// The equality op of a page's JSOp::StrictEq, StrictNe, Eq or Ne.
InputCompareOp InputCompareOpForJSOp(JSOp op);

// Every function below returns at once unless comparisons are recorded and one
// string carries an attacker source. They may GC, so callers pass rooted strings
// and treat each call as one that can GC. They never throw.

// Two strings compared for equality.
void RecordInputCompareEquality(JSContext* cx, JS::HandleString lhs,
                                JS::HandleString rhs, bool equal,
                                InputCompareOp op);

// Two values compared for equality, recorded when both are strings or one is
// a string and the other a number.
void RecordInputCompareValues(JSContext* cx, JS::HandleValue lhs,
                              JS::HandleValue rhs, bool equal,
                              InputCompareOp op);

// Whether an object is a window that code of the page can hold: that of its own
// process or of another one, also through a wrapper. Other wrapped objects can
// count too, since their handler does not tell them apart.
bool MayBeWindowProxy(JSObject* obj);

// Two objects compared for equality. Handed to the embedder, which knows the
// senders of messages, when one can be a window and code of the realm has read
// the source of a message (JS::NoteMessageSourceRead).
void RecordInputCompareWindows(JSContext* cx, JS::HandleValue lhs,
                               JS::HandleValue rhs, bool equal,
                               InputCompareOp op);

// The same for code of the page that compares at |place|, a number for its
// source and position. With it a repeat is told without a walk through the
// stack.
void RecordInputCompareWindows(JSContext* cx, JS::HandleObject lhs,
                               JS::HandleObject rhs, bool equal,
                               InputCompareOp op, uint64_t place);

// A string search of |needle| in |haystack|. |fromPosition| says that an
// indexOf started past the first character.
void RecordInputCompareSearch(JSContext* cx, JS::HandleString haystack,
                              JS::HandleString needle, bool present,
                              InputSearch search, bool fromPosition = false);

// Whether a search of |needle| in |haystack| can be recorded, for a caller
// that would search only to record it.
bool MayRecordInputCompareSearch(JSContext* cx, JSString* haystack,
                                 JSString* needle);

// A String.prototype search native that has returned: its receiver and first
// argument as it left them, and its result in rval.
void RecordInputCompareSearchNative(JSContext* cx, const JS::CallArgs& args,
                                    InputSearch search);

// Whether the engine makes a join for a method that notes a step of its own, such
// as replace, link or toLocaleString of an array, so that the page has joined
// nothing.
bool IsJoinOfStringMethod(JSContext* cx);

// The String.prototype method that the page called and that runs a RegExp now, or
// null.
const char* StringMethodOfRegExp(JSContext* cx);

// The step that a RegExp notes in its match, named after the method that the page
// called. Null when that method notes it in its result.
const char* StepOfRegExpMatch(JSContext* cx);

// An execution of |regexp| on |input| from |lastIndex|.
void RecordInputCompareRegExp(JSContext* cx, JS::HandleString input,
                              JS::Handle<RegExpObject*> regexp, bool matched,
                              int32_t lastIndex);

// An element of an Array search compared with the search element, recorded
// when both are strings or the element is a number and the search element a
// string.
void RecordInputCompareArrayElement(JSContext* cx, JS::HandleValue element,
                                    JS::HandleValue searchElement, bool equal,
                                    InputCompareOp op);

// A string compared for equality with a number. NaN makes no record.
void RecordInputCompareNumber(JSContext* cx, JS::HandleString input,
                              double number, bool equal, InputCompareOp op);

// A JSOp::TableSwitch at |pc| of |script| whose discriminant |value| went to
// the default target: a string is recorded as compared with each case value
// whose target is not the default.
void RecordInputCompareTableSwitch(JSContext* cx, JS::HandleScript script,
                                   jsbytecode* pc, JS::HandleValue value);

// Replays the dense search of an Array search native over the elements it
// visited, from |start| towards |end| (inclusive, either direction), and
// records each string pair it compares and each number element compared with
// a search element that is an input. Stops after the first equal pair.
void RecordInputCompareArraySearch(JSContext* cx, JS::HandleObject array,
                                   JS::HandleValue searchElement,
                                   uint32_t start, uint32_t end,
                                   InputCompareOp op);

// Around a lookup by |key| in an object: a property record would show the key,
// so there is none for a key that came out of a cookie.
class MOZ_RAII AutoSuppressCookieKeyRecord {
  mozilla::Maybe<AutoSuppressInputObjectRecord> suppress_;

 public:
  AutoSuppressCookieKeyRecord(JSContext* cx, const JS::Value& key) {
    if (IsCookieText(key)) {
      suppress_.emplace(cx);
    }
  }
};

// The operation of a lookup record.
enum class InputLookupOp : uint8_t {
  GetElem,
  In,
  HasOwn,
  MapGet,
  MapHas,
  SetHas,
};

// Whether a lookup of |key| can make a record. JIT code leaves such a key to
// the VM.
inline bool MayRecordInputLookup(const JS::Value& key) {
  return MOZ_UNLIKELY(InputLookupsEnabled()) && key.isString() &&
         key.toString()->isTainted();
}

// |key| was looked up in |table|. |found| is nothing when the result does not
// tell whether the table has it.
void RecordInputLookup(JSContext* cx, JS::HandleObject table,
                       JS::HandleValue key, mozilla::Maybe<bool> found,
                       InputLookupOp op);

}  // namespace js

#endif  // vm_InputCompare_h
