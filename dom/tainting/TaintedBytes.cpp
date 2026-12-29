/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "TaintedBytes.h"

#include <algorithm>
#include <cstring>

#include "TaintUTF8.h"
#include "js/friend/BufferTaint.h"
#include "js/experimental/TypedData.h"
#include "mozilla/CycleCollectedJSContext.h"
#include "mozilla/Encoding.h"
#include "mozilla/MathAlgorithms.h"
#include "mozilla/Maybe.h"
#include "mozilla/StaticPrefs_tainting.h"
#include "mozilla/UniquePtr.h"
#include "mozilla/dom/BlobImpl.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/InputReflection.h"
#include "mozilla/dom/ReflectionCandidates.h"
#include "mozilla/dom/ReflectionData.h"
#include "nsIGlobalObject.h"
#include "nsIInputStream.h"
#include "nsPIDOMWindow.h"
#include "nsStreamUtils.h"
#include "nsString.h"

using namespace mozilla;
using namespace mozilla::dom;

namespace {

// What Utf8Walk is for UTF-8, for the bytes of another encoding, which it
// decodes again.
class DecodingWalk {
 public:
  DecodingWalk(mozilla::Span<const uint8_t> aBytes, const Encoding& aEncoding,
               bool aStream)
      : mBytes(aBytes),
        mDecoder(aEncoding.NewDecoderWithoutBOMHandling()),
        mStream(aStream) {}

  uint32_t UnitsBefore(size_t aByte) { return Decode(aByte); }

  // One byte more finishes a character that is cut there. When that byte is a
  // character of its own, it counts too. At the end of the text a character
  // that is cut becomes a replacement character.
  uint32_t UnitsThrough(size_t aByte) {
    return aByte < mBytes.Length() ? Decode(aByte + 1) : Finish(mStream);
  }

  uint32_t Finish(bool aStream) {
    Decode(mBytes.Length());
    if (!aStream && !mFinished) {
      Decode(mozilla::Span<const uint8_t>(), true);
      mFinished = true;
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
  bool mStream;
  bool mFinished = false;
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

static bool HaveSamePlaces(const StringTaint& aOne, const StringTaint& aOther) {
  return std::equal(aOne.begin(), aOne.end(), aOther.begin(), aOther.end(),
                    [](const TaintRange& aLeft, const TaintRange& aRight) {
                      return aLeft.begin() == aRight.begin() &&
                             aLeft.end() == aRight.end();
                    });
}

void TaintedBytesRing::Remember(Span<const uint8_t> aBytes,
                                const StringTaint& aTaint, bool aIsAnswer) {
  SafeStringTaint taint = aTaint.safeSubTaint(0, aBytes.Length());
  // A text that comes again and again must not push the others out. With taint
  // at other places it is another one: each tells of what the other one lacks.
  for (size_t i = mEntries.Length(); i-- > 0;) {
    if (mEntries[i].mIsAnswer == aIsAnswer &&
        Span<const uint8_t>(mEntries[i].mBytes) == aBytes &&
        HaveSamePlaces(mEntries[i].mTaint, taint)) {
      Entry entry = std::move(mEntries[i]);
      mEntries.RemoveElementAt(i);
      entry.mTaint = std::move(taint);
      mEntries.AppendElement(std::move(entry));
      return;
    }
  }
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
  entry.mTaint = std::move(taint);
  entry.mIsAnswer = aIsAnswer;
  mTotal += aBytes.Length();
  mEntries.AppendElement(std::move(entry));
}

bool TaintedBytesRing::Entry::MayHold(Span<const uint8_t> aBytes) {
  constexpr size_t kGroup = sizeof(uint32_t);
  constexpr size_t kBits = 64;
  MOZ_ASSERT(aBytes.Length() >= kGroup && mBytes.Length() >= kGroup);
  // At least a bit for each group.
  const auto placeOf = [&](const uint8_t* aGroup) {
    uint32_t group;
    memcpy(&group, aGroup, kGroup);
    return (group * 0x9E3779B97F4A7C15u >> 32) & (mGroups.Length() * kBits - 1);
  };
  if (mGroups.IsEmpty()) {
    mGroups.SetLength(RoundUpPow2(mBytes.Length() / kBits + 1));
    std::fill(mGroups.begin(), mGroups.end(), 0);
    for (size_t i = 0; i + kGroup <= mBytes.Length(); i++) {
      const size_t place = placeOf(&mBytes[i]);
      mGroups[place / kBits] |= uint64_t(1) << (place % kBits);
    }
  }
  for (size_t i = 0; i + kGroup <= aBytes.Length(); i++) {
    const size_t place = placeOf(&aBytes[i]);
    if (!(mGroups[place / kBits] >> (place % kBits) & 1)) {
      return false;
    }
  }
  return true;
}

bool TaintedBytesRing::HoldsAnyOf(size_t aLength) const {
  return std::any_of(
      mEntries.begin(), mEntries.end(),
      [&](const Entry& aEntry) { return aEntry.mBytes.Length() >= aLength; });
}

SafeStringTaint TaintedBytesRing::TaintOfWhole(
    Span<const uint8_t> aBytes) const {
  for (size_t i = mEntries.Length(); i-- > 0;) {
    if (Span<const uint8_t>(mEntries[i].mBytes) == aBytes) {
      return mEntries[i].mTaint.safeCopy();
    }
  }
  return SafeStringTaint();
}

SafeStringTaint TaintedBytesRing::TaintOf(Span<const uint8_t> aBytes) {
  for (size_t i = mEntries.Length(); i-- > 0;) {
    if (aBytes.Length() > mEntries[i].mBytes.Length() ||
        !mEntries[i].MayHold(aBytes)) {
      continue;
    }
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
        return taint.safeSubTaint(*start, *start + aBytes.Length());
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
    taint = TaintOfBytes({AsChars(bytes).data(), bytes.Length()}, text, 0,
                         bytes.Length());
  }
  TaintNewBytes(aBytes, taint);
}

nsTArray<uint8_t> BytesInMemory(BlobImpl& aBlob) {
  IgnoredErrorResult error;
  const uint64_t size = aBlob.GetSize(error);
  if (error.Failed() || size == 0 || size > kTaintedBytesMax ||
      !aBlob.IsMemoryFile()) {
    return {};
  }
  nsCOMPtr<nsIInputStream> stream;
  aBlob.CreateInputStream(getter_AddRefs(stream), error);
  nsTArray<uint8_t> bytes;
  // It gives what is there and does not wait.
  if (error.Failed() || !stream ||
      NS_FAILED(NS_ConsumeStream(stream, uint32_t(size), bytes)) ||
      bytes.Length() != size) {
    return {};
  }
  return bytes;
}

bool RemembersBytes(uint64_t aLength) {
  const TaintedBytesRing* ring = CurrentRing();
  return ring && ring->HoldsAnyOf(aLength);
}

SafeStringTaint RecallTaintedBytes(Span<const uint8_t> aBytes) {
  const TaintedBytesRing* ring = CurrentRing();
  return ring ? ring->TaintOfWhole(aBytes) : SafeStringTaint();
}

StreamedBodyTaint::StreamedBodyTaint(SafeStringTaint&& aTaint)
    : mTaint(std::move(aTaint)) {}

StreamedBodyTaint::StreamedBodyTaint(ReflectionData* aData)
    : mScanner(MakeUnique<ReflectionScanner>(aData)) {}

StreamedBodyTaint::~StreamedBodyTaint() = default;

void StreamedBodyTaint::TaintNextPiece(nsIGlobalObject* aGlobal,
                                       JS::Handle<JSObject*> aView,
                                       size_t aLength, bool aIsNew) {
  const uint64_t begin = mRead;
  mRead += aLength;
  if (!mScanner) {
    if (mTaint.hasTaint() && mRead <= UINT32_MAX) {
      JS::SetTaintOfBytes(aView, aLength, mTaint.safeSubTaint(begin, mRead));
    }
    return;
  }
  if (begin >= kTaintedBytesMax) {
    // The page can hand over a buffer with the taint of an earlier piece.
    if (!aIsNew) {
      JS::SetTaintOfBytes(aView, aLength, StringTaint());
    }
    return;
  }
  const auto pieceOf = [&](const JS::AutoRequireNoGC& aNoGC) {
    bool isShared;
    return Span<const uint8_t>(static_cast<uint8_t*>(JS_GetArrayBufferViewData(
                                   aView, &isShared, aNoGC)),
                               aLength);
  };
  const size_t before = mTail.Length();
  {
    JS::AutoCheckCannotGC nogc;
    mTail.AppendElements(
        pieceOf(nogc).To(std::min<uint64_t>(aLength, kTaintedBytesMax - begin)));
  }
  nsPIDOMWindowInner* inner = aGlobal ? aGlobal->GetAsInnerWindow() : nullptr;
  SafeStringTaint taint;
  mScanner->TaintBytes(inner ? inner->GetExtantDoc() : nullptr, mTail, before,
                       taint);
  const SafeStringTaint own = taint.safeSubTaint(before, mTail.Length());
  if (mTail.Length() > kReflectionMaxValueBytes) {
    mTail.RemoveElementsAt(0, mTail.Length() - kReflectionMaxValueBytes);
  }
  {
    JS::AutoCheckCannotGC nogc;
    RememberTaintedAnswer(pieceOf(nogc), own);
  }
  if (aIsNew) {
    TaintNewBytes(aView, own);
  } else {
    JS::SetTaintOfBytes(aView, aLength, own);
  }
}

SafeStringTaint TaintOfPageBytes(JSObject* aObject, Span<const uint8_t> aBytes,
                                 const JS::AutoRequireNoGC& aNoGC) {
  bool changed;
  SafeStringTaint own = JS::GetTaintOfBytes(aObject, &changed, aNoGC);
  TaintedBytesRing* ring = CurrentRing();
  if ((!own.hasTaint() || changed) && ring && aBytes.Length() >= 4 &&
      ring->HoldsAnyOf(aBytes.Length()) && !JS::AreBytesKnown(aObject, aNoGC)) {
    SafeStringTaint found = ring->TaintOf(aBytes);
    if (found.hasTaint()) {
      return found;
    }
  }
  return own;
}

SafeStringTaint TaintOfText(Span<const uint8_t> aBytes,
                            const StringTaint& aTaint,
                            const Encoding& aEncoding, bool aStream,
                            uint32_t aLength) {
  if (!aTaint.hasTaint() || aEncoding.IsSingleByte()) {
    return aTaint.safeSubTaint(0, aLength);
  }
  return &aEncoding == UTF_8_ENCODING
             ? TaintOfUtf8(aBytes, aTaint, aStream, aLength)
             : TaintOfCharacters(DecodingWalk(aBytes, aEncoding, aStream),
                                 aTaint, aStream, aLength);
}

void TaintBase64(nsAString& aText, uint32_t aFrom, const StringTaint& aBytes) {
  SafeStringTaint taint(aBytes);
  taint.toBase64();
  aText.Taint().insert(aFrom, taint.safeSubTaint(0, aText.Length() - aFrom));
}
