/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_TaintedBytes_h
#define mozilla_dom_TaintedBytes_h

#include "Taint.h"
#include "mozilla/Span.h"
#include "nsStringFwd.h"

namespace mozilla {
class Encoding;
}

// Foxhound: bytes carry no taint, so text that becomes bytes (atob's binary
// string, TextEncoder.encode) and an answer of fetch() that writes an input back
// and is read as bytes are remembered with their taint, and
// TextDecoder.decode gives decoded text the taint of its characters when at
// least four bytes of its input are, or lie within, such remembered bytes. The
// characters are known of UTF-8 and of the encodings of single bytes. Another
// text is tainted as a whole. Main thread only, a few recent entries.
void RememberTaintedUtf8(const nsACString& aText);
// The ranges count bytes.
void RememberTaintedAnswer(mozilla::Span<const uint8_t> aBytes,
                           const StringTaint& aTaint);
// More bytes than this are not remembered.
constexpr size_t kTaintedBytesMax = 1 << 20;
void RememberTaintedBinaryString(const nsAString& aBinary);
SafeStringTaint RecallTaintedBytes(mozilla::Span<const uint8_t> aBytes,
                                   const mozilla::Encoding& aEncoding,
                                   bool aStream, uint32_t aDecodedLength);

#endif  // mozilla_dom_TaintedBytes_h
