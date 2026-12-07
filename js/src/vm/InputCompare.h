/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: comparison records. A page that compares or searches a string
 * tainted by an attacker source reveals the needle it looks for. The record
 * points of every tier call the functions below, which hand a record of kind
 * "compare" to the embedder (js/friend/TaintInputReport.h). See
 * taint/docs/InputReports.md.
 */

#ifndef vm_InputCompare_h
#define vm_InputCompare_h

#include <stdint.h>

#include "jstaint.h"
#include "js/CallArgs.h"
#include "js/RootingAPI.h"
#include "js/TypeDecls.h"
#include "vm/Opcodes.h"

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

// Every function below returns at once unless comparisons are recorded, one
// string carries an attacker source and the other does not. They may GC, so
// callers pass rooted strings and treat each call as one that can GC. They
// never throw.

// Two strings compared for equality.
void RecordInputCompareEquality(JSContext* cx, JS::HandleString lhs,
                                JS::HandleString rhs, bool equal,
                                InputCompareOp op);

// Two values compared for equality, recorded when both are strings or one is
// a string and the other a number.
void RecordInputCompareValues(JSContext* cx, JS::HandleValue lhs,
                              JS::HandleValue rhs, bool equal,
                              InputCompareOp op);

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

}  // namespace js

#endif  // vm_InputCompare_h
