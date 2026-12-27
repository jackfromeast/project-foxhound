/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "TaintedBytes.h"

#include <algorithm>
#include <cstring>

#include "js/friend/BufferTaint.h"
#include "js/experimental/TypedData.h"
#include "mozilla/CycleCollectedJSContext.h"
#include "mozilla/Encoding.h"
#include "mozilla/Maybe.h"
#include "mozilla/StaticPrefs_tainting.h"
#include "mozilla/UniquePtr.h"
#include "nsString.h"

using namespace mozilla;
using namespace mozilla::dom;

namespace {

// Walks along the characters of UTF-8 and counts the UTF-16 units that a
// decoder makes of them. Of bytes that are no character it makes one
// replacement character, for as many bytes as could begin one.
class Utf8Walk {
 public:
  explicit Utf8Walk(mozilla::Span<const uint8_t> aBytes) : mBytes(aBytes) {
    Look();
  }

  // The first byte of the character that has a unit.
  uint32_t StartOf(uint32_t aUnit) {
    SkipASCII(aUnit - std::min(aUnit, mUnit));
    while (mLength && mUnit + mUnits <= aUnit) {
      Next();
    }
    return mByte;
  }

  // The byte behind the character that has the unit before |aUnit|.
  uint32_t EndOf(uint32_t aUnit) {
    SkipASCII(aUnit - std::min(aUnit, mUnit));
    while (mLength && mUnit < aUnit) {
      Next();
    }
    return mByte;
  }

  // The units before the character that has a byte.
  uint32_t UnitsBefore(size_t aByte) {
    SkipASCII(aByte - std::min(aByte, mByte));
    while (mLength && mByte + mLength <= aByte) {
      Next();
    }
    return mUnit;
  }

  // The units up to the end of the character that has the byte before |aByte|.
  uint32_t UnitsThrough(size_t aByte) {
    SkipASCII(aByte - std::min(aByte, mByte));
    while (mLength && mByte < aByte) {
      Next();
    }
    return mUnit;
  }

  // The units of all bytes. A stream keeps a character that is cut.
  uint32_t Finish(bool aStream) {
    const uint32_t units = UnitsThrough(mBytes.Length());
    return units - (mEndsCut && aStream);
  }

 private:
  void SkipASCII(size_t aMost) {
    const auto next = mBytes.From(mByte);
    const size_t skipped =
        Encoding::ASCIIValidUpTo(next.To(std::min(aMost, next.Length())));
    if (skipped) {
      mByte += skipped;
      mUnit += skipped;
      Look();
    }
  }

  void Next() {
    mByte += mLength;
    mUnit += mUnits;
    Look();
  }

  // Measures the character at |mByte|.
  void Look() {
    mLength = mUnits = mByte < mBytes.Length() ? 1 : 0;
    if (!mLength) {
      return;
    }
    const uint8_t lead = mBytes[mByte];
    const size_t whole = lead < 0xC2 || lead > 0xF4 ? 1
                         : lead < 0xE0              ? 2
                         : lead < 0xF0              ? 3
                                                    : 4;
    // The second byte of some characters has a smaller range.
    uint8_t least = lead == 0xE0 ? 0xA0 : lead == 0xF0 ? 0x90 : 0x80;
    uint8_t most = lead == 0xED ? 0x9F : lead == 0xF4 ? 0x8F : 0xBF;
    for (; mLength < whole; mLength++) {
      if (mByte + mLength == mBytes.Length()) {
        mEndsCut = true;
        return;
      }
      const uint8_t byte = mBytes[mByte + mLength];
      if (byte < least || byte > most) {
        return;
      }
      least = 0x80;
      most = 0xBF;
    }
    mUnits = whole == 4 ? 2 : 1;
  }

  mozilla::Span<const uint8_t> mBytes;
  // The character that comes next. Behind the last one it has no byte.
  size_t mByte = 0;
  uint32_t mUnit = 0;
  size_t mLength = 0;
  uint32_t mUnits = 0;
  bool mEndsCut = false;
};

// The same for the bytes of another encoding, which it decodes again.
class DecodingWalk {
 public:
  DecodingWalk(mozilla::Span<const uint8_t> aBytes, const Encoding& aEncoding)
      : mBytes(aBytes), mDecoder(aEncoding.NewDecoderWithoutBOMHandling()) {}

  uint32_t UnitsBefore(size_t aByte) { return Decode(aByte); }

  // One byte more finishes a character that is cut there. When that byte is a
  // character of its own, it counts too.
  uint32_t UnitsThrough(size_t aByte) {
    return Decode(std::min(aByte + 1, mBytes.Length()));
  }

  uint32_t Finish(bool aStream) {
    Decode(mBytes.Length());
    if (!aStream) {
      Decode(mozilla::Span<const uint8_t>(), true);
    }
    return mUnit;
  }

 private:
  uint32_t Decode(size_t aEnd) {
    while (mByte < aEnd) {
      const size_t length = std::min<size_t>(aEnd - mByte, 1024);
      Decode(mBytes.Subspan(mByte, length), false);
      mByte += length;
    }
    return mUnit;
  }

  void Decode(mozilla::Span<const uint8_t> aPiece, bool aIsLast) {
    mText.SetLength(mDecoder->MaxUTF16BufferLength(aPiece.Length()).value());
    mUnit += std::get<2>(mDecoder->DecodeToUTF16(aPiece, mText, aIsLast));
  }

  mozilla::Span<const uint8_t> mBytes;
  mozilla::UniquePtr<mozilla::Decoder> mDecoder;
  nsTArray<char16_t> mText;
  size_t mByte = 0;
  uint32_t mUnit = 0;
};

constexpr size_t kTaintedBytesEntries = 32;
constexpr size_t kTaintedBytesTotal = 4 << 20;
// A page can fetch many answers, and they must not push out the other texts.
constexpr ptrdiff_t kTaintedAnswers = 4;

// Where |aBytes| begin in |aKept|, at |aFrom| or behind it but before |aLimit|.
Maybe<size_t> FindBytes(mozilla::Span<const uint8_t> aKept,
                        mozilla::Span<const uint8_t> aBytes, size_t aFrom,
                        size_t aLimit) {
  if (aBytes.Length() > aKept.Length()) {
    return Nothing();
  }
  const uint8_t* const limit =
      aKept.Elements() + std::min(aLimit, aKept.Length() - aBytes.Length() + 1);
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

// The input of a decoder, with taint whose ranges count its bytes, and the
// length of the text that the decoder gave.
struct Decoded {
  mozilla::Span<const uint8_t> mBytes;
  const StringTaint& mTaint;
  bool mIsStream;
  uint32_t mLength;
};

// Taints the characters that each range has a byte of.
template <typename Walk>
SafeStringTaint TaintOfCharacters(const Decoded& aDecoded, Walk aWalk) {
  nsTArray<TaintRange> ranges;
  for (const TaintRange& range : aDecoded.mTaint) {
    const uint32_t begin = aWalk.UnitsBefore(range.begin());
    ranges.AppendElement(
        TaintRange(begin, aWalk.UnitsThrough(range.end()), range.flow()));
  }
  // What a decoder gives for the first bytes depends on those of the piece
  // before, and it leaves out a byte order mark. So the units count from the
  // end.
  const int64_t shift =
      int64_t(aDecoded.mLength) - aWalk.Finish(aDecoded.mIsStream);
  const auto place = [&](uint32_t aUnit) {
    return uint32_t(std::clamp<int64_t>(shift + aUnit, 0, aDecoded.mLength));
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

SafeStringTaint TaintOfText(const Decoded& aDecoded,
                            const Encoding& aEncoding) {
  if (aEncoding.IsSingleByte()) {
    return aDecoded.mTaint.safeCopy();
  }
  return &aEncoding == UTF_8_ENCODING
             ? TaintOfCharacters(aDecoded, Utf8Walk(aDecoded.mBytes))
             : TaintOfCharacters(aDecoded,
                                 DecodingWalk(aDecoded.mBytes, aEncoding));
}

// Null when this thread has none.
TaintedBytesRing* CurrentRing() {
  CycleCollectedJSContext* context = CycleCollectedJSContext::Get();
  return context ? context->TaintedBytes().get() : nullptr;
}

}  // namespace

void TaintedBytesRing::RemoveAt(size_t aIndex) {
  mTotal -= mEntries[aIndex].mBytes.Length();
  mEntries.RemoveElementAt(aIndex);
}

void TaintedBytesRing::Remember(Span<const uint8_t> aBytes,
                                const StringTaint& aTaint, bool aIsAnswer) {
  const auto isAnswer = [](const Entry& aEntry) { return aEntry.mIsAnswer; };
  if (aIsAnswer && std::count_if(mEntries.begin(), mEntries.end(), isAnswer) >=
                       kTaintedAnswers) {
    RemoveAt(std::find_if(mEntries.begin(), mEntries.end(), isAnswer) -
             mEntries.begin());
  }
  while (
      mEntries.Length() >= kTaintedBytesEntries ||
      (!mEntries.IsEmpty() && mTotal + aBytes.Length() > kTaintedBytesTotal)) {
    RemoveAt(0);
  }
  Entry entry;
  if (!entry.mBytes.AppendElements(aBytes.Elements(), aBytes.Length(),
                                   fallible)) {
    return;
  }
  entry.mTaint = aTaint.safeCopy();
  entry.mIsAnswer = aIsAnswer;
  mTotal += aBytes.Length();
  mEntries.AppendElement(std::move(entry));
}

bool TaintedBytesRing::HoldsAnyOf(size_t aLength) const {
  return std::any_of(
      mEntries.begin(), mEntries.end(),
      [&](const Entry& aEntry) { return aEntry.mBytes.Length() >= aLength; });
}

SafeStringTaint TaintedBytesRing::TaintOfDecodedText(
    Span<const uint8_t> aBytes, const Encoding& aEncoding, bool aStream,
    uint32_t aDecodedLength) const {
  for (size_t i = mEntries.Length(); i-- > 0;) {
    const Span<const uint8_t> kept(mEntries[i].mBytes);
    const SafeStringTaint& taint = mEntries[i].mTaint;
    size_t searched = 0;
    for (const TaintRange& range : taint) {
      // Bytes that hold a part of the range start and end in these.
      const size_t from = std::max(
          searched,
          range.begin() - std::min<size_t>(range.begin(), aBytes.Length() - 1));
      if (const Maybe<size_t> start =
              FindBytes(kept, aBytes, from, range.end())) {
        const SafeStringTaint part =
            taint.safeSubTaint(*start, *start + aBytes.Length());
        return TaintOfText({aBytes, part, aStream, aDecodedLength}, aEncoding);
      }
      searched = range.end();
    }
  }
  return SafeStringTaint();
}

static void Remember(Span<const uint8_t> aBytes, const StringTaint& aTaint,
                     bool aIsAnswer) {
  if (!aTaint.hasTaint() || aBytes.IsEmpty() ||
      aBytes.Length() > kTaintedBytesMax || !StaticPrefs::tainting_active()) {
    return;
  }
  if (CycleCollectedJSContext* context = CycleCollectedJSContext::Get()) {
    UniquePtr<TaintedBytesRing>& ring = context->TaintedBytes();
    if (!ring) {
      ring = MakeUnique<TaintedBytesRing>();
    }
    ring->Remember(aBytes, aTaint, aIsAnswer);
  }
}

void RememberTaintedBytes(Span<const uint8_t> aBytes,
                          const StringTaint& aTaint) {
  Remember(aBytes, aTaint, false);
}

void RememberTaintedAnswer(Span<const uint8_t> aBytes,
                           const StringTaint& aTaint) {
  Remember(aBytes, aTaint, true);
}

void RememberTaintedBinaryString(const nsAString& aBinary) {
  if (!aBinary.isTainted()) {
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

SafeStringTaint TaintOfUtf8Bytes(Span<const uint8_t> aUtf8,
                                 const StringTaint& aText) {
  // Two ranges can share a character of two units.
  Utf8Walk walk(aUtf8);
  SafeStringTaint taint;
  uint32_t last = 0;
  for (const TaintRange& range : aText) {
    const uint32_t begin = std::max(last, walk.StartOf(range.begin()));
    const uint32_t end = walk.EndOf(range.end());
    if (begin < end) {
      taint.append(TaintRange(begin, end, range.flow()));
      last = end;
    }
  }
  return taint;
}

void TaintNewBytes(JSObject* aBytes, const StringTaint& aTaint) {
  if (aTaint.hasTaint()) {
    JS::SetTaintOfBytes(aBytes, SIZE_MAX, aTaint);
  }
  // Without anything to look in, nobody asks whether they are known.
  if (CurrentRing()) {
    JS::NoteKnownBytes(aBytes);
  }
}

void TaintNewStreamedUtf8(JSObject* aBytes, const nsAString& aText,
                          bool aFlush) {
  SafeStringTaint taint;
  if (aText.isTainted()) {
    JS::AutoCheckCannotGC nogc;
    bool isShared;
    const Span<const uint8_t> bytes(
        JS_GetUint8ArrayData(aBytes, &isShared, nogc),
        JS_GetTypedArrayLength(aBytes));
    // A stream keeps the first half of a pair of units for the next chunk.
    const bool keepsLast =
        !aFlush && NS_IS_HIGH_SURROGATE(aText.CharAt(aText.Length() - 1));
    // One more when it kept one before, one less without a byte order mark.
    const int64_t more =
        int64_t(Utf8Walk(bytes).Finish(false)) - (aText.Length() - keepsLast);
    SafeStringTaint text(aText.Taint(), more < 0 ? -more : 0, aText.Length());
    text.shift(0, more > 0 ? more : 0);
    taint = TaintOfUtf8Bytes(bytes, text);
  }
  TaintNewBytes(aBytes, taint);
}

SafeStringTaint TaintOfDecodedText(JSObject* aObject,
                                   Span<const uint8_t> aBytes,
                                   const Encoding& aEncoding, bool aStream,
                                   uint32_t aDecodedLength,
                                   const JS::AutoRequireNoGC& aNoGC) {
  bool changed;
  const SafeStringTaint own = JS::GetTaintOfBytes(aObject, &changed, aNoGC);
  const TaintedBytesRing* ring = CurrentRing();
  if ((!own.hasTaint() || changed) && ring && aBytes.Length() >= 4 &&
      ring->HoldsAnyOf(aBytes.Length()) && !JS::AreBytesKnown(aObject, aNoGC)) {
    SafeStringTaint found =
        ring->TaintOfDecodedText(aBytes, aEncoding, aStream, aDecodedLength);
    if (found.hasTaint()) {
      return found;
    }
  }
  if (!own.hasTaint()) {
    return SafeStringTaint();
  }
  return TaintOfText({aBytes, own, aStream, aDecodedLength}, aEncoding);
}
