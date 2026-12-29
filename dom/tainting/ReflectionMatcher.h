/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_ReflectionMatcher_h
#define mozilla_dom_ReflectionMatcher_h

#include "mozilla/Span.h"
#include "nsTArray.h"

namespace mozilla {

namespace net {
class ReflectionCandidate;
}  // namespace net

namespace dom {

// Foxhound: finds the values and sub-tokens of reflection candidates in a
// buffer of UTF-8 or UTF-16 code units, with one rolling hash per buffer.
class ReflectionMatcher final {
 public:
  static constexpr uint32_t kMaxMatches = 1024;

  // A candidate whose value or sub-token a needle is.
  struct Owner {
    uint32_t mCandidate;
    bool mSubToken;
  };

  // [mBegin, mEnd) in code units of the scanned buffer.
  struct Match {
    uint32_t mNeedle;
    uint32_t mBegin;
    uint32_t mEnd;
  };

  explicit ReflectionMatcher(
      const nsTArray<net::ReflectionCandidate>& aCandidates);

  bool IsEmpty() const { return mOwners.IsEmpty(); }
  uint32_t MaxLength16() const { return mUtf16.mMaxLength; }
  const nsTArray<Owner>& Owners(uint32_t aNeedle) const {
    return mOwners[aNeedle];
  }

  // Appends the matches that end after aMinEnd and start at or after
  // aMinBegin, sorted by start. A match that lies inside a longer accepted
  // match is dropped, unless it gives taint and the longer one does not.
  void Scan(Span<const char16_t> aText, uint32_t aMinEnd,
            nsTArray<Match>& aOut, uint32_t aMinBegin = 0) const;
  void Scan(Span<const char> aText, uint32_t aMinEnd,
            nsTArray<Match>& aOut) const;

 private:
  // Enough that a scan for the values of a full URL, each in up to six forms, is
  // as fast as one for a few.
  static constexpr uint32_t kSlots = 4096;

  template <typename CharT>
  struct Table {
    nsTArray<nsTArray<CharT>> mNeedles;
    nsTArray<uint32_t> mPrefixHash;
    nsTArray<int32_t> mNext;
    int32_t mHeads[kSlots];
    uint32_t mWindow = 0;
    uint32_t mPower = 1;
    uint32_t mMaxLength = 0;

    void Build();
    void Scan(Span<const CharT> aText, uint32_t aMinEnd,
              nsTArray<Match>& aOut) const;
  };

  void KeepOutermost(nsTArray<Match>& aMatches, size_t aFrom) const;

  nsTArray<nsTArray<Owner>> mOwners;
  // For each needle whether an owner gives taint.
  nsTArray<bool> mGivesTaint;
  Table<char> mUtf8;
  Table<char16_t> mUtf16;
};

}  // namespace dom
}  // namespace mozilla

#endif  // mozilla_dom_ReflectionMatcher_h
