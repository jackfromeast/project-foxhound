/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: where a server wrote a request parameter back, for Wave 4
 * reflection records. See taint/docs/InputReports.md.
 */

#ifndef mozilla_dom_ReflectionTypes_h
#define mozilla_dom_ReflectionTypes_h

#include <cstdint>

#include "mozilla/Assertions.h"
#include "mozilla/StaticPrefs_tainting.h"

namespace mozilla::dom {

inline bool InputReflectionsEnabled() {
  return StaticPrefs::tainting_input_report_enabled() &&
         StaticPrefs::tainting_active() &&
         StaticPrefs::tainting_input_reflection_enabled();
}

enum class ReflectionWhere : uint8_t {
  Location,
  Refresh,
  SetCookie,
  Text,
  Attribute,
  InlineScript,
  ResponseBody,
  ResponseHeader,
};

// Static strings, so that records may keep the pointer.
inline const char* ReflectionWhereName(ReflectionWhere aWhere) {
  switch (aWhere) {
    case ReflectionWhere::Location:
      return "Location";
    case ReflectionWhere::Refresh:
      return "Refresh";
    case ReflectionWhere::SetCookie:
      return "Set-Cookie";
    case ReflectionWhere::Text:
      return "text";
    case ReflectionWhere::Attribute:
      return "attribute";
    case ReflectionWhere::InlineScript:
      return "inline script";
    case ReflectionWhere::ResponseBody:
      return "response body";
    case ReflectionWhere::ResponseHeader:
      return "response header";
  }
  MOZ_CRASH("Unexpected ReflectionWhere");
}

}  // namespace mozilla::dom

#endif  // mozilla_dom_ReflectionTypes_h
