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
#include "js/friend/BufferTaint.h"
#include "mozilla/Span.h"
#include "mozilla/UniquePtr.h"
#include "nsStringFwd.h"
#include "nsTArray.h"

class nsIGlobalObject;

namespace mozilla {
class Encoding;
namespace dom {
class BlobImpl;
class ReflectionData;
class ReflectionScanner;
}  // namespace dom
}  // namespace mozilla

// Foxhound: the taint of text that becomes bytes and a text again, see "Bytes"
// in taint/docs/TaintFlow.md.
//
// The bytes of a buffer have taint (js/friend/BufferTaint.h). Whoever writes a
// buffer calls TaintNewBytes, and whoever reads one asks TaintOfPageBytes.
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
  // The taint of |aBytes| as they stand in bytes that are remembered. None when
  // they do not lie within any.
  SafeStringTaint TaintOf(Span<const uint8_t> aBytes);
  // The same when they are all of what is remembered.
  SafeStringTaint TaintOfWhole(Span<const uint8_t> aBytes) const;
  bool HoldsAnyOf(size_t aLength) const;

 private:
  struct Entry {
    nsTArray<uint8_t> mBytes;
    // Its ranges count bytes.
    SafeStringTaint mTaint;
    bool mIsAnswer = false;
    // Which groups of four bytes are in it, a bit for the hash of each. Made
    // when somebody looks for bytes, and empty until then.
    nsTArray<uint64_t> mGroups;

    // Says at once of nearly all bytes that are not in it that they are not.
    bool MayHold(Span<const uint8_t> aBytes);
  };
  void RemoveAt(size_t aIndex);

  nsTArray<Entry> mEntries;
  size_t mTotal = 0;
};

// The taint of a body that a page reads as a stream, piece by piece.
class StreamedBodyTaint {
 public:
  // |aTaint| is that of the whole body, as a Blob knows it.
  explicit StreamedBodyTaint(SafeStringTaint&& aTaint);
  // The body can write an input back. A value that two pieces share is tainted
  // in the second one, since the page has the first one already.
  explicit StreamedBodyTaint(ReflectionData* aData);
  ~StreamedBodyTaint();

  // The next |aLength| bytes of the body have been written to the start of
  // |aView|, a new array or one that the page handed over.
  void TaintNextPiece(nsIGlobalObject* aGlobal, JS::Handle<JSObject*> aView,
                      size_t aLength, bool aIsNew);

 private:
  SafeStringTaint mTaint;
  UniquePtr<ReflectionScanner> mScanner;
  // The end of what was searched.
  nsTArray<uint8_t> mTail;
  uint64_t mRead = 0;
};

}  // namespace mozilla::dom

// More bytes than this are not remembered.
constexpr size_t kTaintedBytesMax = JS::kMaxKnownBytes;

// The ranges count bytes.
void RememberTaintedBytes(mozilla::Span<const uint8_t> aBytes,
                          const StringTaint& aTaint);
void RememberTaintedAnswer(mozilla::Span<const uint8_t> aBytes,
                           const StringTaint& aTaint);
void RememberTaintedBinaryString(const nsAString& aBinary);

// Gives the buffer or view |aBytes|, which the browser just made, the taint
// |aTaint|. Its ranges count bytes.
void TaintNewBytes(JSObject* aBytes, const StringTaint& aTaint);
// The same for what a stream of an encoder gave for |aText|.
void TaintNewStreamedUtf8(JSObject* aBytes, const nsAString& aText,
                          bool aFlush);

// The bytes of |aBlob| when they are in memory and at most kTaintedBytesMax,
// else none. Never waits for a file or for another process.
nsTArray<uint8_t> BytesInMemory(mozilla::dom::BlobImpl& aBlob);

// Whether this thread remembers a text of at least |aLength| bytes. Else nobody
// has to get them for the next function.
bool RemembersBytes(uint64_t aLength);

// The taint of remembered bytes that are the same as these.
SafeStringTaint RecallTaintedBytes(mozilla::Span<const uint8_t> aBytes);

// The taint of |aBytes|, which stand in the buffer or view |aObject|. When code
// of the page can have written them, at least four are looked for in the bytes
// that this thread remembers.
SafeStringTaint TaintOfPageBytes(JSObject* aObject,
                                 mozilla::Span<const uint8_t> aBytes,
                                 const JS::AutoRequireNoGC& aNoGC);

// The taint of the text of |aLength| units that a decoder made of |aBytes|,
// whose taint is |aTaint|. A character has the taint of its bytes.
SafeStringTaint TaintOfText(mozilla::Span<const uint8_t> aBytes,
                            const StringTaint& aTaint,
                            const mozilla::Encoding& aEncoding, bool aStream,
                            uint32_t aLength);

// The same for the base64 that begins at |aFrom| in |aText|.
void TaintBase64(nsAString& aText, uint32_t aFrom, const StringTaint& aBytes);

#endif  // mozilla_dom_TaintedBytes_h
