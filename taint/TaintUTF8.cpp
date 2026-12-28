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
      offset += length;
    }
    if (flow && i >= begin) {
      out.append(TaintRange(i - begin, i - begin + 1, *flow));
    }
  }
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
