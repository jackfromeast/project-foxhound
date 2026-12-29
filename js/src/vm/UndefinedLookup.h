/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: names that a page asks for and that others can supply. A name that
 * no object has can come from Object.prototype, once an attacker can write
 * there, and one that is asked on a window, the document or a form also from an
 * element. Every tier leaves a lookup that finds nothing to the VM while these
 * are recorded: no stub and no cache keeps the answer "missing". So the records
 * are made at the end of the lookup itself, in the functions below, which hand
 * them to the embedder (JS::NameLookup in js/friend/TaintInputReport.h). See
 * taint/docs/InputReports.md.
 */

#ifndef vm_UndefinedLookup_h
#define vm_UndefinedLookup_h

#include "mozilla/Atomics.h"
#include "mozilla/Likely.h"

#include <stdint.h>

#include "js/Id.h"
#include "js/RootingAPI.h"
#include "js/TypeDecls.h"
#include "js/Value.h"

namespace js {

// Which lookups are recorded. In one number, because code asks for both kinds
// at the end of each lookup that finds nothing.
constexpr uint32_t kUndefinedLookups = 1;
constexpr uint32_t kClobberingLookups = 2;
extern mozilla::Atomic<uint32_t, mozilla::Relaxed> gNameLookups;

// Whether lookups that find nothing are recorded, on every object.
inline bool UndefinedLookupsEnabled() {
  return MOZ_UNLIKELY(gNameLookups & kUndefinedLookups);
}

// Whether lookups are recorded that an element can answer.
inline bool ClobberingLookupsEnabled() {
  return MOZ_UNLIKELY(gNameLookups & kClobberingLookups);
}

inline bool NameLookupsEnabled() { return MOZ_UNLIKELY(gNameLookups != 0); }

// Whether the answer "missing" for |id| has to come from the VM. A number is an
// index, which no record tells.
inline bool MayRecordUndefinedLookup(JS::PropertyKey id) {
  return UndefinedLookupsEnabled() && id.isString();
}

// Every function below may GC. None throws or runs code of the page.

// A read of |id| on |object| found nothing. |last| ends the chain of prototypes
// that was looked through.
void RecordUndefinedLookup(JSContext* cx, JS::HandleValue object,
                           JS::HandleId id, JSObject* last);

// |id in object| is false. |options| is what the engine takes |object| for when
// it asks by itself (JS::NameLookup).
void RecordUndefinedIn(JSContext* cx, JS::HandleObject object, JS::HandleId id,
                       const char* options = nullptr);

// A loop over the names of |object|, which lists what others add to
// Object.prototype.
void RecordLoopOverNames(JSContext* cx, JS::HandleObject object);

// The name |id| of code in |envChain| was found in |found|, or nowhere when
// that is null. In the handler of an attribute, as onclick="name", the element,
// its form and the document are asked before the window.
void RecordLookupOfName(JSContext* cx, JS::HandleObject envChain,
                        JS::HandleObject found, JS::HandleId id);

// The same for the innermost frame, whose call or compound assignment of |id|
// found the name in |found| before.
void RecordBoundName(JSContext* cx, JS::HandleObject found, JS::HandleId id);

}  // namespace js

#endif  // vm_UndefinedLookup_h
