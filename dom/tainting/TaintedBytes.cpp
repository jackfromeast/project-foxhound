/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "TaintedBytes.h"

#include <algorithm>
#include <cstring>

#include "mozilla/Encoding.h"
#include "mozilla/Maybe.h"
#include "mozilla/StaticPrefs_tainting.h"
#include "nsString.h"
#include "nsTArray.h"
#include "nsThreadUtils.h"

using namespace mozilla;

namespace {

struct TaintedBytes {
  nsTArray<uint8_t> mBytes;
  // Its ranges count bytes.
  SafeStringTaint mTaint;
  bool mIsAnswer = false;
};

// Walks along the characters of UTF-8 and counts their UTF-16 units.
class Utf8Walk {
 public:
  explicit Utf8Walk(mozilla::Span<const uint8_t> aBytes) : mBytes(aBytes) {}

  static bool StartsCharacter(uint8_t aByte) { return (aByte & 0xC0) != 0x80; }

  // The start of the character that has a unit.
  uint32_t StartOf(uint32_t aUnit) {
    const uint32_t end = EndOf(aUnit);
    return mUnit > aUnit ? mLastStart : end;
  }

  // The end of the character that has the unit before |aUnit|.
  uint32_t EndOf(uint32_t aUnit) {
    while (mUnit < aUnit && mByte < mBytes.Length()) {
      Next();
    }
    return mByte;
  }

  uint32_t UnitOf(size_t aByte) {
    while (mByte < aByte) {
      Next();
    }
    return mUnit;
  }

 private:
  void Next() {
    mLastStart = mByte;
    mUnit += mBytes[mByte] < 0xF0 ? 1 : 2;
    do {
      mByte++;
    } while (mByte < mBytes.Length() && !StartsCharacter(mBytes[mByte]));
  }

  mozilla::Span<const uint8_t> mBytes;
  size_t mByte = 0;
  size_t mLastStart = 0;
  uint32_t mUnit = 0;
};

constexpr size_t kTaintedBytesEntries = 32;
// A page can fetch many answers, and they must not push out the other texts.
constexpr ptrdiff_t kTaintedAnswers = 4;

nsTArray<TaintedBytes>& TaintedBytesRing() {
  static nsTArray<TaintedBytes> sRing;
  return sRing;
}

// Where |aBytes| begin in |aKept|, at |aFrom| or behind it but before |aLimit|.
Maybe<size_t> FindBytes(mozilla::Span<const uint8_t> aKept,
                        mozilla::Span<const uint8_t> aBytes, size_t aFrom,
                        size_t aLimit) {
  if (aBytes.Length() > aKept.Length()) {
    return Nothing();
  }
  const uint8_t* const limit =
      aKept.Elements() +
      std::min(aLimit, aKept.Length() - aBytes.Length() + 1);
  for (const uint8_t* at = aKept.Elements() + aFrom; at < limit; at++) {
    at = static_cast<const uint8_t*>(memchr(at, aBytes[0], limit - at));
    if (!at) {
      break;
    }
    if (memcmp(at, aBytes.Elements(), aBytes.Length()) == 0) {
      return Some(at - aKept.Elements());
    }
  }
  return Nothing();
}

// Bytes |mStart| to |mEnd| of |mKept| are the input of a decoder that gave a
// text of |mLength| units.
struct DecodedPart {
  const TaintedBytes& mKept;
  size_t mStart;
  size_t mEnd;
  uint32_t mLength;
};

// Taints all of a text whose characters cannot be told from its bytes. Each
// range goes on to about where the next one begins, but has one unit at least,
// so that its source is not lost.
SafeStringTaint TaintOfWholeText(const DecodedPart& aPart) {
  SafeStringTaint taint;
  const TaintRange* last = nullptr;
  uint32_t begin = 0;
  const auto appendUpTo = [&](uint32_t aEnd) {
    if (last && begin < aEnd) {
      taint.append(TaintRange(begin, aEnd, last->flow()));
      begin = aEnd;
    }
  };
  const SafeStringTaint bytes =
      aPart.mKept.mTaint.safeSubTaint(aPart.mStart, aPart.mEnd);
  for (const TaintRange& range : bytes) {
    const uint32_t about =
        uint64_t(range.begin()) * aPart.mLength / (aPart.mEnd - aPart.mStart);
    appendUpTo(std::min(std::max(about, begin + 1), aPart.mLength));
    last = &range;
  }
  appendUpTo(aPart.mLength);
  return taint;
}

// Taints the characters that each range has a byte of. Gives nothing when the
// bytes are no UTF-8.
Maybe<SafeStringTaint> TaintOfUtf8(const DecodedPart& aPart, bool aStream) {
  const mozilla::Span<const uint8_t> kept(aPart.mKept.mBytes);
  const auto startOf = [&kept](size_t aByte) {
    while (aByte > 0 && !Utf8Walk::StartsCharacter(kept[aByte])) {
      aByte--;
    }
    return aByte;
  };
  // The part with all bytes of the characters that its ends cut.
  const size_t first = startOf(aPart.mStart);
  size_t end = aPart.mEnd;
  while (end < kept.Length() && !Utf8Walk::StartsCharacter(kept[end])) {
    end++;
  }
  const auto characters = kept.FromTo(first, end);
  if (Encoding::UTF8ValidUpTo(characters) != characters.Length()) {
    return Nothing();
  }

  // What a decoder gives for the start of the part depends on the bytes before
  // it, and it leaves out a byte order mark. So the units are counted from the
  // end, where a stream keeps a character that is cut.
  const bool isCut = end > aPart.mEnd;
  const size_t whole = isCut ? startOf(aPart.mEnd) : end;
  const int64_t shift = int64_t(aPart.mLength) - (isCut && !aStream) -
                        Utf8Walk(characters).UnitOf(whole - first);
  Utf8Walk walk(characters);
  const auto unitOf = [&](size_t aByte) {
    return uint32_t(std::clamp<int64_t>(shift + walk.UnitOf(aByte - first), 0,
                                        aPart.mLength));
  };

  SafeStringTaint taint;
  uint32_t last = 0;
  for (const TaintRange& range : aPart.mKept.mTaint) {
    if (range.end() <= first || range.begin() >= aPart.mEnd) {
      continue;
    }
    const uint32_t from = range.begin() <= aPart.mStart
                              ? last
                              : std::max(last, unitOf(startOf(range.begin())));
    const uint32_t to =
        range.end() >= aPart.mEnd ? aPart.mLength : unitOf(range.end());
    if (from < to) {
      taint.append(TaintRange(from, to, range.flow()));
      last = to;
    }
  }
  return Some(std::move(taint));
}

}  // namespace

static void RememberTaintedBytes(mozilla::Span<const uint8_t> aBytes,
                                 const StringTaint& aTaint,
                                 bool aIsAnswer = false) {
  if (!NS_IsMainThread() || !aTaint.hasTaint() || aBytes.IsEmpty() ||
      aBytes.Length() > kTaintedBytesMax || !StaticPrefs::tainting_active()) {
    return;
  }
  nsTArray<TaintedBytes>& ring = TaintedBytesRing();
  const auto isAnswer = [](const TaintedBytes& aKept) {
    return aKept.mIsAnswer;
  };
  if (aIsAnswer &&
      std::count_if(ring.begin(), ring.end(), isAnswer) >= kTaintedAnswers) {
    ring.RemoveElementAt(std::find_if(ring.begin(), ring.end(), isAnswer));
  } else if (ring.Length() >= kTaintedBytesEntries) {
    ring.RemoveElementAt(0);
  }
  TaintedBytes* entry = ring.AppendElement(fallible);
  if (!entry || !entry->mBytes.AppendElements(aBytes.Elements(), aBytes.Length(),
                                               fallible)) {
    if (entry) {
      ring.RemoveLastElement();
    }
    return;
  }
  entry->mTaint = aTaint.safeCopy();
  entry->mIsAnswer = aIsAnswer;
}

void RememberTaintedAnswer(mozilla::Span<const uint8_t> aBytes,
                           const StringTaint& aTaint) {
  RememberTaintedBytes(aBytes, aTaint, true);
}

void RememberTaintedUtf8(const nsACString& aText) {
  // The ranges of the text count its UTF-16 units. Two of them can share a
  // character of two units.
  const auto bytes = mozilla::AsBytes(mozilla::Span(aText));
  Utf8Walk walk(bytes);
  SafeStringTaint taint;
  uint32_t last = 0;
  for (const TaintRange& range : aText.Taint()) {
    const uint32_t begin = std::max(last, walk.StartOf(range.begin()));
    const uint32_t end = walk.EndOf(range.end());
    if (begin < end) {
      taint.append(TaintRange(begin, end, range.flow()));
      last = end;
    }
  }
  RememberTaintedBytes(bytes, taint);
}

void RememberTaintedBinaryString(const nsAString& aBinary) {
  if (!aBinary.isTainted() || !NS_IsMainThread()) {
    return;
  }
  nsTArray<uint8_t> bytes;
  if (!bytes.SetCapacity(aBinary.Length(), fallible)) {
    return;
  }
  for (uint32_t i = 0; i < aBinary.Length(); i++) {
    bytes.AppendElement(uint8_t(aBinary[i]));
  }
  RememberTaintedBytes(bytes, aBinary.Taint());
}

SafeStringTaint RecallTaintedBytes(mozilla::Span<const uint8_t> aBytes,
                                   const Encoding& aEncoding, bool aStream,
                                   uint32_t aDecodedLength) {
  if (!NS_IsMainThread() || aBytes.Length() < 4) {
    return SafeStringTaint();
  }
  nsTArray<TaintedBytes>& ring = TaintedBytesRing();
  for (size_t i = ring.Length(); i-- > 0;) {
    const mozilla::Span<const uint8_t> kept(ring[i].mBytes);
    size_t searched = 0;
    for (const TaintRange& range : ring[i].mTaint) {
      // Bytes that hold a part of the range start and end in these.
      const size_t from = std::max(
          searched,
          range.begin() - std::min<size_t>(range.begin(), aBytes.Length() - 1));
      const Maybe<size_t> start = FindBytes(kept, aBytes, from, range.end());
      if (start) {
        const DecodedPart part{ring[i], *start, *start + aBytes.Length(),
                               aDecodedLength};
        if (aEncoding.IsSingleByte()) {
          return ring[i].mTaint.safeSubTaint(part.mStart, part.mEnd);
        }
        Maybe<SafeStringTaint> taint;
        if (&aEncoding == UTF_8_ENCODING) {
          taint = TaintOfUtf8(part, aStream);
        }
        return taint ? taint.extract() : TaintOfWholeText(part);
      }
      searched = range.end();
    }
  }
  return SafeStringTaint();
}
