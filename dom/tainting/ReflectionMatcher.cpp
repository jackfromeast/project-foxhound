/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/dom/ReflectionMatcher.h"

#include <algorithm>
#include <type_traits>

#include "mozilla/net/NeckoChannelParams.h"
#include "nsString.h"

namespace mozilla::dom {

namespace {

constexpr uint32_t kBase = 0x01000193;

template <typename CharT>
uint32_t Unit(CharT aChar) {
  return std::is_same_v<CharT, char> ? uint32_t(uint8_t(aChar))
                                     : uint32_t(aChar);
}

uint32_t Slot(uint32_t aHash, uint32_t aSlots) {
  return (aHash ^ (aHash >> 16)) & (aSlots - 1);
}

}  // namespace

namespace {

// The value as a JSON string literal writes it, without the quotes, or empty
// when that is the value itself. With aSlash, "/" is written as "\\/" too.
nsCString JsonEscaped(const nsCString& aValue, bool aSlash, bool aHtml = false) {
  nsCString out;
  bool changed = false;
  for (uint32_t i = 0; i < aValue.Length(); i++) {
    unsigned char c = static_cast<unsigned char>(aValue[i]);
    switch (c) {
      case '"': out.AppendLiteral("\\\""); changed = true; break;
      case '\\': out.AppendLiteral("\\\\"); changed = true; break;
      case '\b': out.AppendLiteral("\\b"); changed = true; break;
      case '\f': out.AppendLiteral("\\f"); changed = true; break;
      case '\n': out.AppendLiteral("\\n"); changed = true; break;
      case '\r': out.AppendLiteral("\\r"); changed = true; break;
      case '\t': out.AppendLiteral("\\t"); changed = true; break;
      case '/':
        if (aSlash) {
          out.AppendLiteral("\\/");
          changed = true;
        } else {
          out.Append('/');
        }
        break;
      case '<':
      case '>':
      case '&':
      case '\'':
        // React and Next.js write these as \u003c and so on, so that the JSON
        // cannot close the script element it sits in.
        if (aHtml) {
          out.AppendPrintf("\\u%04x", c);
          changed = true;
        } else {
          out.Append(char(c));
        }
        break;
      default:
        if (c < 0x20) {
          out.AppendPrintf("\\u%04x", c);
          changed = true;
        } else {
          out.Append(char(c));
        }
    }
  }
  if (!changed) {
    out.Truncate();
  }
  return out;
}

}  // namespace

ReflectionMatcher::ReflectionMatcher(
    const nsTArray<net::ReflectionCandidate>& aCandidates) {
  nsTArray<nsCString> needles;
  auto add = [&](const nsCString& aNeedle, uint32_t aCandidate,
                 bool aSubToken) {
    if (aNeedle.IsEmpty()) {
      return;
    }
    size_t index = needles.IndexOf(aNeedle);
    if (index == needles.NoIndex) {
      index = needles.Length();
      needles.AppendElement(aNeedle);
      mOwners.AppendElement();
      mGivesTaint.AppendElement(false);
    }
    mGivesTaint[index] |= aCandidates[aCandidate].taint();
    mOwners[index].AppendElement(Owner{aCandidate, aSubToken});
  };
  for (uint32_t i = 0; i < aCandidates.Length(); i++) {
    add(aCandidates[i].value(), i, false);
    add(aCandidates[i].subToken(), i, true);
    // Foxhound: a server that puts the value in a JSON or script string
    // literal escapes it, so the escaped forms are searched as well.
    add(JsonEscaped(aCandidates[i].value(), false), i, false);
    add(JsonEscaped(aCandidates[i].value(), true), i, false);
    add(JsonEscaped(aCandidates[i].value(), false, true), i, false);
    add(JsonEscaped(aCandidates[i].value(), true, true), i, false);
  }
  for (const nsCString& needle : needles) {
    mUtf8.mNeedles.AppendElement()->AppendElements(needle.BeginReading(),
                                                   needle.Length());
    NS_ConvertUTF8toUTF16 wide(needle);
    mUtf16.mNeedles.AppendElement()->AppendElements(wide.BeginReading(),
                                                    wide.Length());
  }
  mUtf8.Build();
  mUtf16.Build();
}

template <typename CharT>
void ReflectionMatcher::Table<CharT>::Build() {
  std::fill(std::begin(mHeads), std::end(mHeads), -1);
  if (mNeedles.IsEmpty()) {
    return;
  }
  mWindow = UINT32_MAX;
  for (const auto& needle : mNeedles) {
    mWindow = std::min<uint32_t>(mWindow, needle.Length());
    mMaxLength = std::max<uint32_t>(mMaxLength, needle.Length());
  }
  mPower = 1;
  for (uint32_t i = 1; i < mWindow; i++) {
    mPower *= kBase;
  }
  for (uint32_t k = 0; k < mNeedles.Length(); k++) {
    uint32_t hash = 0;
    for (uint32_t i = 0; i < mWindow; i++) {
      hash = hash * kBase + Unit(mNeedles[k][i]);
    }
    uint32_t slot = Slot(hash, kSlots);
    mPrefixHash.AppendElement(hash);
    mNext.AppendElement(mHeads[slot]);
    mHeads[slot] = int32_t(k);
  }
}

template <typename CharT>
void ReflectionMatcher::Table<CharT>::Scan(Span<const CharT> aText,
                                           uint32_t aMinEnd,
                                           nsTArray<Match>& aOut) const {
  size_t length = aText.Length();
  if (mNeedles.IsEmpty() || length < mWindow || length > UINT32_MAX) {
    return;
  }
  const CharT* text = aText.Elements();
  uint32_t hash = 0;
  for (uint32_t i = 0; i < mWindow; i++) {
    hash = hash * kBase + Unit(text[i]);
  }
  for (size_t i = 0;; i++) {
    for (int32_t k = mHeads[Slot(hash, kSlots)]; k >= 0; k = mNext[k]) {
      const auto& needle = mNeedles[k];
      size_t end = i + needle.Length();
      if (mPrefixHash[k] != hash || end > length || end <= aMinEnd ||
          !std::equal(needle.begin(), needle.end(), text + i)) {
        continue;
      }
      if (aOut.Length() >= kMaxMatches) {
        return;
      }
      aOut.AppendElement(Match{uint32_t(k), uint32_t(i), uint32_t(end)});
    }
    if (i + mWindow >= length) {
      return;
    }
    hash = (hash - Unit(text[i]) * mPower) * kBase + Unit(text[i + mWindow]);
  }
}

void ReflectionMatcher::KeepOutermost(nsTArray<Match>& aMatches,
                                      size_t aFrom) const {
  std::sort(aMatches.begin() + aFrom, aMatches.end(),
            [](const Match& aA, const Match& aB) {
              if (aA.mBegin != aB.mBegin) {
                return aA.mBegin < aB.mBegin;
              }
              return aA.mEnd > aB.mEnd;
            });
  uint32_t maxEnd = 0;
  uint32_t maxEndWithTaint = 0;
  size_t kept = aFrom;
  for (size_t i = aFrom; i < aMatches.Length(); i++) {
    // A value of an earlier page gives no taint. The page can have one of its own
    // in the same text.
    const bool givesTaint = mGivesTaint[aMatches[i].mNeedle];
    if (aMatches[i].mEnd <= (givesTaint ? maxEndWithTaint : maxEnd)) {
      continue;
    }
    maxEnd = std::max(maxEnd, aMatches[i].mEnd);
    if (givesTaint) {
      maxEndWithTaint = std::max(maxEndWithTaint, aMatches[i].mEnd);
    }
    aMatches[kept++] = aMatches[i];
  }
  aMatches.TruncateLength(kept);
}

void ReflectionMatcher::Scan(Span<const char16_t> aText, uint32_t aMinEnd,
                             nsTArray<Match>& aOut, uint32_t aMinBegin) const {
  size_t from = aOut.Length();
  mUtf16.Scan(aText, aMinEnd, aOut);
  for (size_t i = aOut.Length(); i > from; i--) {
    if (aOut[i - 1].mBegin < aMinBegin) {
      aOut.RemoveElementAt(i - 1);
    }
  }
  KeepOutermost(aOut, from);
}

void ReflectionMatcher::Scan(Span<const char> aText, uint32_t aMinEnd,
                             nsTArray<Match>& aOut) const {
  size_t from = aOut.Length();
  mUtf8.Scan(aText, aMinEnd, aOut);
  KeepOutermost(aOut, from);
}

}  // namespace mozilla::dom
