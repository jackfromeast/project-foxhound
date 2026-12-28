/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "nsExpatTaint.h"

#include <algorithm>

#include "nsCRT.h"
#include "nsString.h"

static bool IsSpace(char16_t aChar) {
  return aChar == ' ' || aChar == '\t' || aChar == '\n' || aChar == '\r';
}

nsExpatTaint::Place::Place(const nsScanner& aScanner, uint32_t aIndex)
    : mAt(aScanner.PlaceOf(aIndex)), mIndex(aIndex) {
  aScanner.EndReading(mEnd);
  const StringTaint& taint = aScanner.Taint();
  mRangesEnd = taint.end();
  mRange = std::partition_point(
      taint.begin(), mRangesEnd,
      [&](const TaintRange& aRange) { return aRange.end() <= aIndex; });
}

char16_t nsExpatTaint::Place::Next() {
  const char16_t c = *mAt;
  ++mAt;
  mIndex++;
  if (c == '\r') {
    // A line end is one character.
    if (IsAt('\n')) {
      ++mAt;
      mIndex++;
    }
    return '\n';
  }
  return c;
}

bool nsExpatTaint::Place::Skip(const char* aText) {
  for (; *aText; aText++) {
    if (!IsAt(*aText)) {
      return false;
    }
    Next();
  }
  return true;
}

void nsExpatTaint::Place::SkipTo(char16_t aChar) {
  while (!AtEnd() && !IsAt(aChar)) {
    Next();
  }
}

void nsExpatTaint::Place::SkipSpace(bool aIsSpace) {
  while (!AtEnd() && IsSpace(*mAt) == aIsSpace) {
    Next();
  }
}

const TaintFlow* nsExpatTaint::Place::Flow() {
  while (mRange != mRangesEnd && mRange->end() <= mIndex) {
    ++mRange;
  }
  return mRange != mRangesEnd && mRange->begin() <= mIndex ? &mRange->flow()
                                                           : nullptr;
}

bool nsExpatTaint::Place::HasTaintBefore(const Place& aEnd) {
  return Flow() || (mRange != mRangesEnd && mRange->begin() < aEnd.mIndex);
}

nsExpatTaint::nsExpatTaint(const nsScanner& aScanner, uint32_t aIndex)
    : mPlace(aScanner, aIndex) {}

static void Append(SafeStringTaint& aTaint, uint32_t aBegin, uint32_t aLength,
                   const TaintFlow* aFlow) {
  if (aFlow) {
    aTaint.append(TaintRange(aBegin, aBegin + aLength, *aFlow));
  }
}

static SafeStringTaint OfWhole(const TaintFlow& aFlow, uint32_t aLength) {
  return aLength ? SafeStringTaint(aFlow, aLength) : SafeStringTaint();
}

SafeStringTaint nsExpatTaint::OfText(Place aPlace, const char16_t* aText,
                                     uint32_t aLength) {
  SafeStringTaint taint;
  for (uint32_t i = 0; i < aLength && !aPlace.AtEnd(); i++) {
    const TaintFlow* flow = aPlace.Flow();
    if (aPlace.Next() != aText[i]) {
      break;
    }
    Append(taint, i, 1, flow);
  }
  return taint;
}

SafeStringTaint nsExpatTaint::OfCharacters(const char16_t* aText,
                                           uint32_t aLength,
                                           bool aIsCData) const {
  if (mWhole) {
    return OfWhole(*mWhole, aLength);
  }
  if (aIsCData || !mPlace.IsAt('&')) {
    return OfText(mPlace, aText, aLength);
  }
  SafeStringTaint taint;
  Append(taint, 0, aLength, Place(mPlace).Flow());
  return taint;
}

SafeStringTaint nsExpatTaint::OfComment(const char16_t* aText) const {
  if (mWhole) {
    return OfWhole(*mWhole, NS_strlen(aText));
  }
  Place place = mPlace;
  return place.Skip("<!--") ? OfText(place, aText, NS_strlen(aText))
                            : SafeStringTaint();
}

SafeStringTaint nsExpatTaint::OfInstruction(const char16_t* aData) const {
  if (mWhole) {
    return OfWhole(*mWhole, NS_strlen(aData));
  }
  Place place = mPlace;
  if (!place.Skip("<?")) {
    return SafeStringTaint();
  }
  place.SkipSpace(false);
  place.SkipSpace();
  return OfText(place, aData, NS_strlen(aData));
}

nsTArray<SafeStringTaint> nsExpatTaint::OfAttributes(
    const char16_t* const* aPairs, uint32_t aCount) const {
  nsTArray<SafeStringTaint> taints;
  if (mWhole) {
    for (uint32_t i = 0; i < aCount; i++) {
      taints.AppendElement(OfWhole(*mWhole, NS_strlen(aPairs[2 * i + 1])));
    }
    return taints;
  }
  Place place = mPlace;
  if (!place.Skip("<")) {
    // The element stands in the text of an entity.
    return taints;
  }
  for (uint32_t i = 0; i < aCount; i++) {
    while (!place.AtEnd() && !place.IsAt('"') && !place.IsAt('\'') &&
           !place.IsAt('>')) {
      place.Next();
    }
    if (place.AtEnd() || place.IsAt('>')) {
      // The others have their values from the document type.
      break;
    }
    const char16_t quote = place.Next();
    Place value = place;
    place.SkipTo(quote);
    if (value.HasTaintBefore(place)) {
      taints.EnsureLengthAtLeast(aCount);
      taints[i] = OfValue(value, quote, aPairs[2 * i + 1]);
    }
    if (!place.AtEnd()) {
      place.Next();
    }
  }
  return taints;
}

nsExpatTaint::Unit nsExpatTaint::ReadUnit(Place& aPlace) {
  const char16_t c = aPlace.Next();
  if (c != '&') {
    return {IsSpace(c) ? char16_t(' ') : c, 1};
  }
  nsAutoString name;
  while (!aPlace.AtEnd() && !aPlace.IsAt(';')) {
    name.Append(aPlace.Next());
  }
  if (!aPlace.AtEnd()) {
    aPlace.Next();
  }
  if (name.First() == '#') {
    const bool isHex = name.CharAt(1) == 'x';
    nsresult rv;
    const uint32_t code = uint32_t(
        Substring(name, isHex ? 2 : 1).ToInteger(&rv, isHex ? 16 : 10));
    return IS_IN_BMP(code) ? Unit{char16_t(code), 1}
                           : Unit{H_SURROGATE(code), 2};
  }
  static constexpr std::pair<nsLiteralString, char16_t> kNames[] = {
      {u"amp"_ns, '&'},
      {u"lt"_ns, '<'},
      {u"gt"_ns, '>'},
      {u"quot"_ns, '"'},
      {u"apos"_ns, '\''}};
  for (const auto& [known, character] : kNames) {
    if (name == known) {
      return {character, 1};
    }
  }
  return {0, 0};
}

SafeStringTaint nsExpatTaint::OfValue(Place aPlace, char16_t aQuote,
                                      const char16_t* aValue) {
  const uint32_t length = NS_strlen(aValue);
  // What is left for the entities of the document. It is shared out evenly, so
  // the text of a single one, and those of several characters, are right.
  uint32_t entities = 0;
  uint32_t left = length;
  for (Place place = aPlace; !place.AtEnd() && !place.IsAt(aQuote);) {
    const Unit unit = ReadUnit(place);
    entities += unit.mLength == 0;
    left -= std::min(left, unit.mLength);
  }

  SafeStringTaint taint;
  uint32_t at = 0;
  while (at < length && !aPlace.AtEnd() && !aPlace.IsAt(aQuote)) {
    const TaintFlow* flow = aPlace.Flow();
    const Unit unit = ReadUnit(aPlace);
    if (unit.mLength && unit.mFirst != aValue[at]) {
      if (unit.mFirst == ' ') {
        // A value that is a list of names has fewer spaces.
        continue;
      }
      break;
    }
    const uint32_t units = unit.mLength ? unit.mLength : left / entities;
    Append(taint, at, std::min(units, length - at), units ? flow : nullptr);
    at += units;
  }
  return taint;
}
