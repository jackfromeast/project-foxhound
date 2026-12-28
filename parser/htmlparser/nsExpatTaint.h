/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef nsExpatTaint_h_
#define nsExpatTaint_h_

#include "Taint.h"
#include "nsScanner.h"
#include "nsTArray.h"

// Foxhound: Expat knows nothing of taint. It gives a text as the document means
// it, with references replaced and line ends made equal, but it tells where in
// the source the piece begins that it reads. So the source is read again from
// there, next to the text, and each character gets the taint of what it stands
// for. All of a reference counts as its `&`. Where the two differ the taint
// ends.
//
// An answer of a request has one flow from end to end. Then everything has it,
// also what an entity or the document type gives, and nothing is read again.
class MOZ_STACK_CLASS nsExpatTaint {
 public:
  // |aIndex| is the place of the piece, counted in characters since the start.
  nsExpatTaint(const nsScanner& aScanner, uint32_t aIndex);
  // For a source with one flow.
  explicit nsExpatTaint(const TaintFlow& aWhole) : mWhole(&aWhole), mPlace() {}

  // A piece of the text of an element, or of a CDATA section.
  SafeStringTaint OfCharacters(const char16_t* aText, uint32_t aLength,
                               bool aIsCData) const;
  SafeStringTaint OfComment(const char16_t* aText) const;
  SafeStringTaint OfInstruction(const char16_t* aData) const;
  // The values of a start tag, of |aCount| pairs of a name and a value. Those
  // that stand in the source come first. Empty when none has taint.
  nsTArray<SafeStringTaint> OfAttributes(const char16_t* const* aPairs,
                                         uint32_t aCount) const;

 private:
  // A place in the source, which goes forward.
  class Place {
   public:
    Place() = default;
    Place(const nsScanner& aScanner, uint32_t aIndex);

    bool AtEnd() const { return mAt == mEnd; }
    bool IsAt(char16_t aChar) const { return !AtEnd() && *mAt == aChar; }
    char16_t Next();
    // Goes behind |aText| when it stands here.
    bool Skip(const char* aText);
    void SkipTo(char16_t aChar);
    void SkipSpace(bool aIsSpace = true);
    // Null without taint.
    const TaintFlow* Flow();
    bool HasTaintBefore(const Place& aEnd);

   private:
    nsScannerIterator mAt;
    nsScannerIterator mEnd;
    uint32_t mIndex = 0;
    std::vector<TaintRange>::const_iterator mRange;
    std::vector<TaintRange>::const_iterator mRangesEnd;
  };

  // What one character or reference of a value stands for. |mLength| is 0 for
  // an entity of the document, whose text is not known.
  struct Unit {
    char16_t mFirst;
    uint32_t mLength;
  };

  static SafeStringTaint OfText(Place aPlace, const char16_t* aText,
                                uint32_t aLength);
  static SafeStringTaint OfValue(Place aPlace, char16_t aQuote,
                                 const char16_t* aValue);
  static Unit ReadUnit(Place& aPlace);

  const TaintFlow* mWhole = nullptr;
  const Place mPlace;
};

#endif  // nsExpatTaint_h_
