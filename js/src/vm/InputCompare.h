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
#include "js/RootingAPI.h"
#include "js/TypeDecls.h"
#include "vm/Opcodes.h"

namespace js {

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

// Two values compared for equality, recorded when both are strings.
void RecordInputCompareValues(JSContext* cx, JS::HandleValue lhs,
                              JS::HandleValue rhs, bool equal,
                              InputCompareOp op);

// An element and the search element of an Array search.
void RecordInputCompareArray(JSContext* cx, JS::HandleString element,
                             JS::HandleString searchElement, bool equal,
                             InputCompareOp op);

// Replays the dense search of an Array search native over the elements it
// visited, from |start| towards |end| (inclusive, either direction), and
// records each string pair it compares. Stops after the first equal pair.
void RecordInputCompareArraySearch(JSContext* cx, JS::HandleObject array,
                                   JS::HandleValue searchElement,
                                   uint32_t start, uint32_t end,
                                   InputCompareOp op);

}  // namespace js

#endif  // vm_InputCompare_h
