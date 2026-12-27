/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* vim: set ts=8 sts=4 et sw=4 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "TaintUTF8.h"

#include <algorithm>

static bool IsASCII(std::string_view text) {
  return std::all_of(text.begin(), text.end(),
                     [](char byte) { return !(byte & 0x80); });
}

uint32_t TaintUTF16Length(std::string_view text) {
  uint32_t length = 0;
  for (const char byte : text) {
    length += TaintUTF16Length(byte);
  }
  return length;
}

SafeStringTaint TaintOfBytes(std::string_view text, const StringTaint& taint,
                             uint32_t begin, uint32_t end) {
  if (!taint.hasTaint() || begin >= end) {
    return SafeStringTaint();
  }
  if (IsASCII(text.substr(0, end))) {
    return taint.safeSubTaint(begin, end);
  }
  SafeStringTaint out;
  const TaintFlow* flow = nullptr;
  uint32_t offset = 0;
  for (uint32_t i = 0; i < end; i++) {
    if (const uint32_t length = TaintUTF16Length(text[i])) {
      flow = taint.at(offset);
      if (!flow && length > 1) {
        flow = taint.at(offset + 1);
      }
      offset += length;
    }
    if (flow && i >= begin) {
      out.append(TaintRange(i - begin, i - begin + 1, *flow));
    }
  }
  return out;
}

// The number of bytes at the end of |chunk| that are the begin of a character.
static uint32_t UnfinishedLength(std::string_view chunk) {
  for (uint32_t length = 1; length <= 3 && length <= chunk.length(); length++) {
    const auto byte = static_cast<uint8_t>(chunk[chunk.length() - length]);
    if (TaintUTF16Length(byte)) {
      const uint32_t whole = byte >= 0xF0   ? 4
                             : byte >= 0xE0 ? 3
                             : byte >= 0xC0 ? 2
                                            : 1;
      return whole > length ? length : 0;
    }
  }
  return 0;
}

SafeStringTaint TaintOfDecoded(std::string_view chunk, const StringTaint& taint,
                               uint32_t written, bool toUTF16, bool last) {
  if (!taint.hasTaint()) {
    return SafeStringTaint();
  }
  const uint32_t end = chunk.length() - UnfinishedLength(chunk);
  const std::string_view whole = chunk.substr(0, end);
  if (last && end < chunk.length()) {
    const uint32_t replacement = toUTF16 ? 1 : 3;
    const uint32_t begin = written - replacement;
    SafeStringTaint out = TaintOfDecoded(whole, taint, begin, toUTF16);
    if (const TaintFlow* flow = taint.at(end)) {
      out.append(TaintRange(begin, written, *flow));
    }
    return out;
  }
  const uint32_t length = toUTF16 ? TaintUTF16Length(whole) : whole.length();
  const SafeStringTaint own =
      toUTF16 ? TaintOfCharacters(whole, taint) : taint.safeCopy();
  if (length >= written) {
    return own.safeSubTaint(length - written, length);
  }
  SafeStringTaint out;
  const uint32_t before = written - length;
  if (const TaintFlow* flow = taint.at(0)) {
    out.append(TaintRange(0, before, *flow));
  }
  out.concat(own.safeSubTaint(0, length), before);
  return out;
}

SafeStringTaint TaintOfCharacters(std::string_view text,
                                  const StringTaint& taint) {
  if (!taint.hasTaint() || IsASCII(text)) {
    return taint.safeCopy();
  }
  SafeStringTaint out;
  uint32_t offset = 0;
  for (uint32_t i = 0; i < text.length();) {
    const uint32_t length = TaintUTF16Length(text[i]);
    const TaintFlow* flow = taint.at(i++);
    // A character has the first taint of its bytes.
    for (; i < text.length() && !TaintUTF16Length(text[i]); i++) {
      if (!flow) {
        flow = taint.at(i);
      }
    }
    if (flow && length > 0) {
      out.append(TaintRange(offset, offset + length, *flow));
    }
    offset += length;
  }
  return out;
}
