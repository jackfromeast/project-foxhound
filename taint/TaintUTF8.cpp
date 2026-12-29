/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "TaintUTF8.h"

#include <cstring>

// The number of bytes in front of the first one that is no ASCII.
static size_t ASCIILength(mozilla::Span<const uint8_t> aBytes) {
  size_t length = 0;
  for (uint64_t word; length + sizeof(word) <= aBytes.Length();
       length += sizeof(word)) {
    memcpy(&word, aBytes.Elements() + length, sizeof(word));
    if (word & 0x8080808080808080) {
      break;
    }
  }
  while (length < aBytes.Length() && aBytes[length] < 0x80) {
    length++;
  }
  return length;
}

uint32_t Utf8Walk::StartOf(uint32_t aUnit) {
  SkipASCII(aUnit - std::min(aUnit, mUnit));
  while (mLength && mUnit + mUnits <= aUnit) {
    Next();
  }
  return mByte;
}

uint32_t Utf8Walk::EndOf(uint32_t aUnit) {
  SkipASCII(aUnit - std::min(aUnit, mUnit));
  while (mLength && mUnit < aUnit) {
    Next();
  }
  return mByte;
}

uint32_t Utf8Walk::UnitsBefore(size_t aByte) {
  SkipASCII(aByte - std::min(aByte, mByte));
  while (mLength && mByte + mLength <= aByte) {
    Next();
  }
  return mUnit;
}

uint32_t Utf8Walk::UnitsThrough(size_t aByte) {
  SkipASCII(aByte - std::min(aByte, mByte));
  while (mLength && mByte < aByte) {
    Next();
  }
  return mUnit;
}

uint32_t Utf8Walk::Finish(bool aStream) {
  const uint32_t units = UnitsThrough(mBytes.Length());
  return units - (aStream ? mCutUnits : 0);
}

void Utf8Walk::SkipASCII(size_t aMost) {
  const auto next = mBytes.From(mByte);
  const size_t skipped = ASCIILength(next.To(std::min(aMost, next.Length())));
  if (skipped) {
    mByte += skipped;
    mUnit += skipped;
    Look();
  }
}

void Utf8Walk::Next() {
  mByte += mLength;
  mUnit += mUnits;
  Look();
}

void Utf8Walk::Look() {
  // A replacement character has three bytes.
  mUnits = mCountsBytes ? 3 : 1;
  mLength = mByte < mBytes.Length() ? 1 : 0;
  if (!mLength) {
    return;
  }
  const uint8_t lead = mBytes[mByte];
  if (lead < 0x80) {
    mUnits = 1;
    return;
  }
  const size_t whole = lead < 0xC2 || lead > 0xF4 ? 1
                       : lead < 0xE0              ? 2
                       : lead < 0xF0              ? 3
                                                  : 4;
  // The second byte of some characters has a smaller range.
  uint8_t least = lead == 0xE0 ? 0xA0 : lead == 0xF0 ? 0x90 : 0x80;
  uint8_t most = lead == 0xED ? 0x9F : lead == 0xF4 ? 0x8F : 0xBF;
  for (; mLength < whole; mLength++) {
    if (mByte + mLength == mBytes.Length()) {
      mCutUnits = mUnits;
      return;
    }
    const uint8_t byte = mBytes[mByte + mLength];
    if (byte < least || byte > most) {
      return;
    }
    least = 0x80;
    most = 0xBF;
  }
  if (whole > 1) {
    mUnits = mCountsBytes ? whole : whole == 4 ? 2 : 1;
  }
}

SafeStringTaint TaintOfBytes(std::string_view text, const StringTaint& taint,
                             uint32_t begin, uint32_t end) {
  if (!taint.hasTaint() || begin >= end) {
    return SafeStringTaint();
  }
  const auto bytes = mozilla::AsBytes(mozilla::Span(text.data(), end));
  if (ASCIILength(bytes) == end) {
    return taint.safeSubTaint(begin, end);
  }
  SafeStringTaint out;
  Utf8Walk walk(bytes);
  uint32_t last = begin;
  for (const TaintRange& range : taint) {
    // Two ranges can share a character of two units.
    const uint32_t from = std::max(last, walk.StartOf(range.begin()));
    if (from >= end) {
      break;
    }
    const uint32_t to = walk.EndOf(range.end());
    if (from < to) {
      out.append(TaintRange(from - begin, to - begin, range.flow()));
      last = to;
    }
  }
  return out;
}

SafeStringTaint TaintOfUtf8(mozilla::Span<const uint8_t> aUtf8,
                            const StringTaint& aTaint, bool aStream,
                            uint32_t aLength, Utf8Walk::Units aUnits) {
  // Behind a cut character the units and the bytes of ASCII differ.
  if (aLength == aUtf8.Length() && ASCIILength(aUtf8) == aLength) {
    return aTaint.safeCopy();
  }
  return TaintOfCharacters(Utf8Walk(aUtf8, aUnits), aTaint, aStream, aLength);
}
