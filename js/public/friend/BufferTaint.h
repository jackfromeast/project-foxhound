/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: the taint of the bytes in an ArrayBuffer. See "Bytes" in
 * taint/docs/TaintFlow.md.
 *
 * Each function takes a buffer, a view of one or a wrapper of either, and never
 * GCs. It does nothing for shared memory, which another thread can write at any
 * time.
 */

#ifndef js_friend_BufferTaint_h
#define js_friend_BufferTaint_h

#include <stddef.h>

#include "jstypes.h"
#include "Taint.h"

#include "js/GCAPI.h"
#include "js/TypeDecls.h"

namespace JS {

// Gives the first |length| bytes of |obj|, or all when there are fewer, the
// taint |taint|, whose ranges count them, and takes away what they had. To be
// called when the bytes are written.
extern JS_PUBLIC_API void SetTaintOfBytes(JSObject* obj, size_t length,
                                          const StringTaint& taint);

// The taint of the bytes of |obj|. A byte that is another one since has none,
// and |changed| tells of it.
extern JS_PUBLIC_API SafeStringTaint
GetTaintOfBytes(JSObject* obj, bool* changed, const AutoRequireNoGC& nogc);

// Notes that the browser wrote all bytes of |obj| and that SetTaintOfBytes()
// told all of their taint. Longer buffers than this are left out.
constexpr size_t kMaxKnownBytes = size_t(1) << 20;
extern JS_PUBLIC_API void NoteKnownBytes(JSObject* obj);

// Whether the bytes of |obj| are still those that NoteKnownBytes() saw, so that
// their taint need not be looked for anywhere else.
extern JS_PUBLIC_API bool AreBytesKnown(JSObject* obj,
                                        const AutoRequireNoGC& nogc);

}  // namespace JS

#endif  // js_friend_BufferTaint_h
