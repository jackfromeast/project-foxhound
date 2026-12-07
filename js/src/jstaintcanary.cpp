/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/Atomics.h"
#include "mozilla/SIMD.h"

#include <string.h>

#include "jstaint.h"

#include "js/friend/TaintCanary.h"
#include "js/friend/TaintInputReport.h"
#include "vm/JSContext.h"
#include "vm/Runtime.h"

#include "vm/JSContext-inl.h"

namespace {

mozilla::Atomic<bool, mozilla::Relaxed> gTaintCanaryFallback(false);
mozilla::Atomic<JS::TaintSinkActiveCallback> gTaintSinkActive(nullptr);

template <typename CharT>
bool IsTokenChar(CharT aChar) {
  return (aChar >= 'a' && aChar <= 'z') || (aChar >= '0' && aChar <= '9');
}

const char16_t* FindFx(const char16_t* aChars, size_t aLength) {
  return mozilla::SIMD::memchr2x16(aChars, u'f', u'x', aLength);
}

const char* FindFx(const char* aChars, size_t aLength) {
  return mozilla::SIMD::memchr2x8(aChars, 'f', 'x', aLength);
}

const JS::Latin1Char* FindFx(const JS::Latin1Char* aChars, size_t aLength) {
  return reinterpret_cast<const JS::Latin1Char*>(
      FindFx(reinterpret_cast<const char*>(aChars), aLength));
}

// A failed token at i whose [a-z0-9] run ends at j rules out every start in
// (i, j], since each would need the character at j, so the search resumes at
// j + 1 and stays linear.
template <typename CharT>
size_t FindTokens(mozilla::Span<const CharT> aChars, uint32_t* aBegins,
                  size_t aMax) {
  const size_t length = aChars.Length();
  const CharT* chars = aChars.Elements();
  size_t found = 0;
  size_t from = 0;
  while (found < aMax && length - from >= JS::kTaintCanaryLength) {
    const CharT* hit = FindFx(chars + from, length - from);
    if (!hit) {
      break;
    }
    size_t begin = hit - chars;
    if (length - begin < JS::kTaintCanaryLength) {
      break;
    }
    size_t end = begin + 2;
    while (end < begin + JS::kTaintCanaryLength && IsTokenChar(chars[end])) {
      end++;
    }
    if (end == begin + JS::kTaintCanaryLength) {
      if (aBegins) {
        aBegins[found] = uint32_t(begin);
      }
      found++;
      from = end;
    } else {
      from = end + 1;
    }
  }
  return found;
}

}  // namespace

JS_PUBLIC_API size_t JS::FindTaintCanaries(
    mozilla::Span<const char16_t> aChars, uint32_t* aBegins) {
  return FindTokens(aChars, aBegins, kMaxCanariesPerSink);
}

JS_PUBLIC_API size_t JS::FindTaintCanaries(
    mozilla::Span<const JS::Latin1Char> aChars, uint32_t* aBegins) {
  return FindTokens(aChars, aBegins, kMaxCanariesPerSink);
}

JS_PUBLIC_API bool JS::HasTaintCanary(mozilla::Span<const char16_t> aChars) {
  return FindTokens(aChars, nullptr, 1) > 0;
}

JS_PUBLIC_API bool JS::HasTaintCanary(mozilla::Span<const char> aChars) {
  return FindTokens(aChars, nullptr, 1) > 0;
}

JS_PUBLIC_API bool JS::IsTaintCanaryPageCaller(JSContext* cx) {
  if (!cx->runtime()->isMainRuntime() || JS::IsInTaintReportDispatch(cx) ||
      cx->runningWithTrustedPrincipals()) {
    return false;
  }
  JS::InputReadSite site;
  if (!JS::GetInputReadSite(cx, &site)) {
    return false;
  }
  return !site.introducedByDebugger &&
         !(site.filename && strcmp(site.filename, "taint_reporting.js") == 0);
}

JS_PUBLIC_API void JS::SetTaintCanaryFallback(bool aEnabled) {
  gTaintCanaryFallback = aEnabled;
}

JS_PUBLIC_API bool JS::GetTaintCanaryFallback() {
  return gTaintCanaryFallback;
}

JS_PUBLIC_API void JS::SetTaintSinkActiveCallback(
    TaintSinkActiveCallback aCallback) {
  gTaintSinkActive = aCallback;
}

bool js::IsTaintSinkActive(const char* aSink) {
  JS::TaintSinkActiveCallback callback = gTaintSinkActive;
  return !callback || callback(aSink);
}
