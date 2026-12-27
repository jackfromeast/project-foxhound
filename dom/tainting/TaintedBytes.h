/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_TaintedBytes_h
#define mozilla_dom_TaintedBytes_h

#include <stddef.h>
#include <stdint.h>

#include "Taint.h"
#include "js/GCAPI.h"
#include "js/TypeDecls.h"
#include "mozilla/Span.h"
#include "nsStringFwd.h"
#include "nsTArray.h"

namespace mozilla {
class Encoding;
}

// Foxhound: the taint of text that becomes bytes and a text again, see "Bytes"
// in taint/docs/TaintFlow.md.
//
// The bytes of a buffer have taint (js/friend/BufferTaint.h). Whoever writes a
// buffer calls TaintNewBytes, and a decoder asks TaintOfDecodedText.
//
// That does not help when code of the page writes the bytes, as in
// Uint8Array.from(atob(text), c => c.charCodeAt(0)), since a number has no
// taint. So text and answers with taint that became bytes are also remembered
// for each thread, and a decoder looks for its bytes in them when the browser
// does not know who wrote these.

namespace mozilla::dom {

// The latest bytes with taint of one thread.
class TaintedBytesRing {
 public:
  void Remember(Span<const uint8_t> aBytes, const StringTaint& aTaint,
                bool aIsAnswer);
  // The taint of the text that a decoder made of |aBytes|, when at least four
  // of them are, or lie within, bytes that are remembered.
  SafeStringTaint TaintOfDecodedText(Span<const uint8_t> aBytes,
                                     const Encoding& aEncoding, bool aStream,
                                     uint32_t aDecodedLength) const;
  bool HoldsAnyOf(size_t aLength) const;

 private:
  struct Entry {
    nsTArray<uint8_t> mBytes;
    // Its ranges count bytes.
    SafeStringTaint mTaint;
    bool mIsAnswer = false;
  };
  void RemoveAt(size_t aIndex);

  nsTArray<Entry> mEntries;
  size_t mTotal = 0;
};

}  // namespace mozilla::dom

// More bytes than this are not remembered.
constexpr size_t kTaintedBytesMax = 1 << 20;

// The ranges count bytes.
void RememberTaintedBytes(mozilla::Span<const uint8_t> aBytes,
                          const StringTaint& aTaint);
void RememberTaintedAnswer(mozilla::Span<const uint8_t> aBytes,
                           const StringTaint& aTaint);
void RememberTaintedBinaryString(const nsAString& aBinary);

// The taint of |aUtf8|, which was made of a text with the taint |aText|. That
// counts UTF-16 units, and the text can go on behind |aUtf8|.
SafeStringTaint TaintOfUtf8Bytes(mozilla::Span<const uint8_t> aUtf8,
                                 const StringTaint& aText);

// Gives the buffer or view |aBytes|, which the browser just made, the taint
// |aTaint|. Its ranges count bytes.
void TaintNewBytes(JSObject* aBytes, const StringTaint& aTaint);
// The same for what a stream of an encoder gave for |aText|.
void TaintNewStreamedUtf8(JSObject* aBytes, const nsAString& aText,
                          bool aFlush);

// The taint of the text that a decoder made of |aBytes|, which stand in the
// buffer or view |aObject|. A character has the taint of its bytes.
SafeStringTaint TaintOfDecodedText(JSObject* aObject,
                                   mozilla::Span<const uint8_t> aBytes,
                                   const mozilla::Encoding& aEncoding,
                                   bool aStream, uint32_t aDecodedLength,
                                   const JS::AutoRequireNoGC& aNoGC);

#endif  // mozilla_dom_TaintedBytes_h
