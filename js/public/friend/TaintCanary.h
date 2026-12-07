/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: Foxtrot canary tokens at sinks. A sink string whose token carries
 * no attacker source is still reported, with a "canary" source operation on
 * the token. See taint/docs/Sinks.md.
 */

#ifndef js_friend_TaintCanary_h
#define js_friend_TaintCanary_h

#include "mozilla/Span.h"

#include <stddef.h>
#include <stdint.h>

#include "jstypes.h"

#include "js/TypeDecls.h"

namespace JS {

// A token is "fx" followed by 30 characters of [a-z0-9].
inline constexpr size_t kTaintCanaryLength = 32;
inline constexpr size_t kMaxCanariesPerSink = 64;

// Stores the begin offset of each token in aChars, left to right and without
// overlap, at most kMaxCanariesPerSink of them, and returns how many.
extern JS_PUBLIC_API size_t
FindTaintCanaries(mozilla::Span<const char16_t> aChars, uint32_t* aBegins);
extern JS_PUBLIC_API size_t
FindTaintCanaries(mozilla::Span<const JS::Latin1Char> aChars,
                  uint32_t* aBegins);

extern JS_PUBLIC_API bool HasTaintCanary(mozilla::Span<const char16_t> aChars);
extern JS_PUBLIC_API bool HasTaintCanary(mozilla::Span<const char> aChars);

// Whether the code running on cx is page code that the canary fallback
// follows: not a script the debugger introduced, not taint_reporting.js or a
// report dispatch, not privileged, in the main runtime and with a scripted
// frame.
extern JS_PUBLIC_API bool IsTaintCanaryPageCaller(JSContext* cx);

// Mirrors tainting.active && tainting.source.canary.
extern JS_PUBLIC_API void SetTaintCanaryFallback(bool aEnabled);
extern JS_PUBLIC_API bool GetTaintCanaryFallback();

// Whether a tainting.sink.* pref allows the named sink. JS_ReportTaintSink
// asks it before reporting. Set once on the main thread before any worker
// starts; without it every sink is active.
using TaintSinkActiveCallback = bool (*)(const char* aSink);
extern JS_PUBLIC_API void SetTaintSinkActiveCallback(
    TaintSinkActiveCallback aCallback);

}  // namespace JS

#endif  // js_friend_TaintCanary_h
