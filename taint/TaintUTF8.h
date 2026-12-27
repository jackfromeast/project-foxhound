/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * The taint of UTF-8 text.
 *
 * A UTF-8 string that comes from a page counts the UTF-16 units of the page's
 * string in its taint, so that it goes back to the page without a change. Code
 * that goes through the bytes of a text needs its taint by bytes, and streams
 * and buffers have it by bytes.
 */

#ifndef _TaintUTF8_h
#define _TaintUTF8_h

#include <algorithm>
#include <cstdint>
#include <string_view>
#include <vector>

#include "mozilla/Span.h"

#include "Taint.h"

// The UTF-16 units that a byte of valid UTF-8 begins.
inline uint32_t TaintUTF16Length(char byte) {
  const auto value = static_cast<uint8_t>(byte);
  return (value & 0xC0) == 0x80 ? 0 : value >= 0xF0 ? 2 : 1;
}

// Walks along the characters of UTF-8 and counts the units that a decoder makes
// of them, UTF-16 or again UTF-8. Of bytes that are no character it makes one
// replacement character, for as many bytes as could begin one.
class Utf8Walk {
 public:
  enum class Units { UTF16, UTF8 };

  explicit Utf8Walk(mozilla::Span<const uint8_t> aBytes,
                    Units aUnits = Units::UTF16)
      : mBytes(aBytes), mCountsBytes(aUnits == Units::UTF8) {
    Look();
  }
  explicit Utf8Walk(std::string_view aText, Units aUnits = Units::UTF16)
      : Utf8Walk(mozilla::AsBytes(mozilla::Span(aText.data(), aText.length())),
                 aUnits) {}

  // The first byte of the character that has a unit.
  uint32_t StartOf(uint32_t aUnit);

  // The byte behind the character that has the unit before |aUnit|.
  uint32_t EndOf(uint32_t aUnit);

  // The units before the character that has a byte.
  uint32_t UnitsBefore(size_t aByte);

  // The units up to the end of the character that has the byte before |aByte|.
  uint32_t UnitsThrough(size_t aByte);

  // The units of all bytes. A stream keeps a character that is cut.
  uint32_t Finish(bool aStream);

 private:
  void SkipASCII(size_t aMost);
  void Next();
  // Measures the character at |mByte|.
  void Look();

  mozilla::Span<const uint8_t> mBytes;
  // The character that comes next. Behind the last one it has no byte.
  size_t mByte = 0;
  uint32_t mUnit = 0;
  size_t mLength = 0;
  uint32_t mUnits = 0;
  // The units of the last character, when it is cut.
  uint32_t mCutUnits = 0;
  bool mCountsBytes;
};

// The UTF-16 units of a text.
inline uint32_t TaintUTF16Length(std::string_view text) {
  return Utf8Walk(text).Finish(false);
}

// The taint by bytes of the part [begin, end) of |text|, whose |taint| counts
// UTF-16 units.
SafeStringTaint TaintOfBytes(std::string_view text, const StringTaint& taint,
                             uint32_t begin, uint32_t end);

// The taint of the |aLength| units that a decoder gave for the bytes of
// |aWalk|, a text or a piece of a stream. |aTaint| counts the bytes, and a
// character has the taint of its bytes.
template <typename Walk>
SafeStringTaint TaintOfCharacters(Walk aWalk, const StringTaint& aTaint,
                                  bool aStream, uint32_t aLength) {
  if (!aTaint.hasTaint()) {
    return SafeStringTaint();
  }
  std::vector<TaintRange> ranges;
  for (const TaintRange& range : aTaint) {
    const uint32_t begin = aWalk.UnitsBefore(range.begin());
    ranges.emplace_back(begin, aWalk.UnitsThrough(range.end()), range.flow());
  }
  // What a decoder gives for the first bytes depends on those of the piece
  // before, and it leaves out a byte order mark. So the units count from the
  // end.
  const int64_t shift = int64_t(aLength) - aWalk.Finish(aStream);
  const auto place = [&](uint32_t aUnit) {
    return uint32_t(std::clamp<int64_t>(shift + aUnit, 0, aLength));
  };
  SafeStringTaint taint;
  uint32_t last = 0;
  for (const TaintRange& range : ranges) {
    // The first units can be the end of a character of the piece before.
    const uint32_t begin =
        range.begin() == 0 ? last : std::max(last, place(range.begin()));
    const uint32_t end = place(range.end());
    if (begin < end) {
      taint.append(TaintRange(begin, end, range.flow()));
      last = end;
    }
  }
  return taint;
}

// The same for |aUtf8|.
SafeStringTaint TaintOfUtf8(mozilla::Span<const uint8_t> aUtf8,
                            const StringTaint& aTaint, bool aStream,
                            uint32_t aLength,
                            Utf8Walk::Units aUnits = Utf8Walk::Units::UTF16);

#endif
