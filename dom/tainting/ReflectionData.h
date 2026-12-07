/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_ReflectionData_h
#define mozilla_dom_ReflectionData_h

#include "mozilla/net/NeckoChannelParams.h"
#include "nsISupportsImpl.h"

namespace mozilla::dom {

// Foxhound: the reflection data a response carries from the parent process,
// immutable once made, so that documents, responses and requests on any thread
// may share it. See taint/docs/InputReports.md.
class ReflectionData final {
 public:
  NS_INLINE_DECL_THREADSAFE_REFCOUNTING(ReflectionData)

  explicit ReflectionData(net::ReflectionLoadData&& aData)
      : mData(std::move(aData)) {}

  const net::ReflectionLoadData& Data() const { return mData; }

  // The URL at aIndex, or an empty string for an index out of range.
  const nsCString& Url(uint32_t aIndex) const {
    return aIndex < mData.urls().Length() ? mData.urls()[aIndex]
                                          : EmptyCString();
  }

  bool HasCandidates() const { return !mData.candidates().IsEmpty(); }

 private:
  ~ReflectionData() = default;

  const net::ReflectionLoadData mData;
};

}  // namespace mozilla::dom

#endif  // mozilla_dom_ReflectionData_h
