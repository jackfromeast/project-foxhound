/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/Atomics.h"
#include "mozilla/SIMD.h"

#include <algorithm>
#include <string.h>

#include "jstaint.h"

#include "js/friend/TaintCanary.h"
#include "js/friend/TaintInputReport.h"
#include "vm/JSContext.h"
#include "vm/Realm.h"
#include "vm/Runtime.h"

#include "vm/JSContext-inl.h"

namespace {

mozilla::Atomic<bool, mozilla::Relaxed> gTaintCanaryFallback(false);
mozilla::Atomic<JS::TaintSinkActiveCallback> gTaintSinkActive(nullptr);

// Tokens of real pages had at most 17 other characters beside them, and scrambled
// texts 60 or more. An id of 40 signs in front of a token is still no such text.
constexpr size_t kMostOtherChars = 48;

template <typename CharT>
bool IsTokenChar(CharT c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

const char16_t* FindFx(const char16_t* chars, size_t length) {
  return mozilla::SIMD::memchr2x16(chars, u'f', u'x', length);
}

const char* FindFx(const char* chars, size_t length) {
  return mozilla::SIMD::memchr2x8(chars, 'f', 'x', length);
}

const JS::Latin1Char* FindFx(const JS::Latin1Char* chars, size_t length) {
  return reinterpret_cast<const JS::Latin1Char*>(
      FindFx(reinterpret_cast<const char*>(chars), length));
}

// Writes the begin offsets of the tokens in |run|, a run of [a-z0-9] that starts
// at |begin|, and returns how many it wrote or would write, at most |max|. In a
// scrambled text "fx" stands by chance, so a run that is much longer than its
// tokens has none.
template <typename CharT>
size_t FindTokensOfRun(mozilla::Span<const CharT> run, size_t begin,
                       uint32_t* begins, size_t max) {
  size_t found = 0;
  size_t from = 0;
  while (run.Length() - from >= JS::kTaintCanaryLength) {
    const CharT* hit = FindFx(run.Elements() + from, run.Length() - from);
    if (!hit) {
      break;
    }
    const size_t at = hit - run.Elements();
    if (run.Length() - at < JS::kTaintCanaryLength) {
      break;
    }
    if (begins && found < max) {
      begins[found] = uint32_t(begin + at);
    }
    found++;
    from = at + JS::kTaintCanaryLength;
  }
  const size_t others = run.Length() - found * JS::kTaintCanaryLength;
  return others <= kMostOtherChars ? std::min(found, max) : 0;
}

template <typename CharT>
size_t FindTokens(mozilla::Span<const CharT> chars, uint32_t* begins,
                  size_t max) {
  const size_t length = chars.Length();
  size_t found = 0;
  size_t from = 0;
  while (found < max && length - from >= JS::kTaintCanaryLength) {
    const CharT* hit = FindFx(chars.Elements() + from, length - from);
    if (!hit) {
      break;
    }
    size_t begin = hit - chars.Elements();
    size_t end = begin + 2;
    while (begin > from && IsTokenChar(chars[begin - 1])) {
      begin--;
    }
    while (end < length && IsTokenChar(chars[end])) {
      end++;
    }
    found += FindTokensOfRun(chars.FromTo(begin, end), begin,
                             begins ? begins + found : nullptr, max - found);
    from = end;
  }
  return found;
}

}  // namespace

JS_PUBLIC_API size_t JS::FindTaintCanaries(
    mozilla::Span<const char16_t> chars, uint32_t* begins) {
  return FindTokens(chars, begins, kMaxCanariesPerSink);
}

JS_PUBLIC_API size_t JS::FindTaintCanaries(
    mozilla::Span<const JS::Latin1Char> chars, uint32_t* begins) {
  return FindTokens(chars, begins, kMaxCanariesPerSink);
}

JS_PUBLIC_API bool JS::HasTaintCanary(mozilla::Span<const char16_t> chars) {
  return FindTokens(chars, nullptr, 1) > 0;
}

JS_PUBLIC_API bool JS::HasTaintCanary(mozilla::Span<const char> chars) {
  return FindTokens(chars, nullptr, 1) > 0;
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
  const JSPrincipals* trusted = cx->runtime()->trustedPrincipals();
  if (site.realm && trusted && site.realm->principals() == trusted) {
    return false;
  }
  return !site.introducedByDebugger;
}

JS_PUBLIC_API void JS::SetTaintCanaryFallback(bool enabled) {
  gTaintCanaryFallback = enabled;
}

JS_PUBLIC_API bool JS::GetTaintCanaryFallback() {
  return gTaintCanaryFallback;
}

JS_PUBLIC_API void JS::SetTaintSinkActiveCallback(
    TaintSinkActiveCallback callback) {
  gTaintSinkActive = callback;
}

bool js::IsTaintSinkActive(const char* sink) {
  JS::TaintSinkActiveCallback callback = gTaintSinkActive;
  return !callback || !sink || callback(sink);
}
