/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* vim: set ts=8 sts=4 et sw=4 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * The taint of UTF-8 text.
 *
 * A UTF-8 string that comes from a page counts the UTF-16 characters of the
 * page's string in its taint, so that it goes back to the page without a
 * change. Code that goes through the bytes of a text needs its taint by bytes,
 * and streams have it by bytes.
 */

#ifndef _TaintUTF8_h
#define _TaintUTF8_h

#include <cstdint>
#include <string_view>

#include "Taint.h"

// The number of UTF-16 characters that a byte of UTF-8 begins.
inline uint32_t TaintUTF16Length(char byte) {
  const auto value = static_cast<uint8_t>(byte);
  return (value & 0xC0) == 0x80 ? 0 : value >= 0xF0 ? 2 : 1;
}

uint32_t TaintUTF16Length(std::string_view text);

// The taint by bytes of the part [begin, end) of |text|, whose |taint| counts
// characters.
SafeStringTaint TaintOfBytes(std::string_view text, const StringTaint& taint,
                             uint32_t begin, uint32_t end);

// The taint by characters of |text|, whose |taint| counts bytes.
SafeStringTaint TaintOfCharacters(std::string_view text,
                                  const StringTaint& taint);

// The taint of the |written| units, UTF-16 or bytes, that a decoder made of
// |chunk|, a piece of a stream. |taint| counts the bytes of the piece. Its
// first character can have begun in the piece before, its last one can end in
// the next piece, and a byte order mark is left out. In the |last| piece a
// character without its end became a replacement character.
SafeStringTaint TaintOfDecoded(std::string_view chunk, const StringTaint& taint,
                               uint32_t written, bool toUTF16,
                               bool last = false);

#endif
