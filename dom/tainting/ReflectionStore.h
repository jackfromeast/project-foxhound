/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_ReflectionStore_h
#define mozilla_dom_ReflectionStore_h

#include "mozilla/OriginAttributes.h"
#include "mozilla/TimeStamp.h"
#include "mozilla/UniquePtr.h"
#include "mozilla/dom/ReflectionCandidates.h"
#include "nsClassHashtable.h"
#include "nsIObserver.h"
#include "nsString.h"
#include "nsTArray.h"
#include "nsWeakReference.h"

namespace mozilla {

namespace net {
class ReflectionCandidate;
}  // namespace net

namespace dom {

// Foxhound: the request parameters of earlier requests, per origin attributes
// and site, in the parent process, so that a later response can be scanned for
// a stored reflection. Main thread only. See "Stored candidates" in
// taint/docs/InputReports.md.
class ReflectionStore final : public nsIObserver,
                              public nsSupportsWeakReference {
 public:
  NS_DECL_ISUPPORTS
  NS_DECL_NSIOBSERVER

  static constexpr uint32_t kMaxBuckets = 256;
  // Room for the values of four full URLs.
  static constexpr uint32_t kMaxEntriesPerBucket =
      4 * kReflectionMaxCandidatesPerUrl;
  static constexpr size_t kMaxBytesPerBucket = 1024 * 1024;
  static constexpr uint32_t kMaxNavigationValues =
      8 * kReflectionMaxCandidatesPerUrl;
  static constexpr uint32_t kMaxNavigationSets = 64;

  // Null off the main thread and late in shutdown.
  static ReflectionStore* GetOrCreate();

  // Stores the candidates a request to aSiteKey sent, with the request URL
  // aUrl.
  void Add(const OriginAttributes& aAttrs, const nsACString& aSiteKey,
           const nsTArray<net::ReflectionCandidate>& aCandidates,
           const nsACString& aUrl);

  // Notes the values a navigation URL carried, in its query or fragment.
  void AddNavigationValues(const OriginAttributes& aAttrs,
                           const nsTArray<nsCString>& aValues);

  // Appends at most aMax stored candidates of the bucket, most recent first,
  // skipping values in aSkip. Their URLs are appended to aUrls.
  void AppendStored(const OriginAttributes& aAttrs, const nsACString& aSiteKey,
                    const nsTArray<nsCString>& aSkip, uint32_t aMax,
                    nsTArray<nsCString>& aUrls,
                    nsTArray<net::ReflectionCandidate>& aOut);

  // Whether a navigation URL under aAttrs carried aValue.
  bool WasNavigated(const OriginAttributes& aAttrs, const nsACString& aValue);

  void ClearAll();

 private:
  struct Entry {
    nsCString mKey;
    bool mKeyCut = false;
    nsCString mValue;
    nsCString mSubToken;
    nsCString mUrl;
    TimeStamp mTime;

    size_t Bytes() const;
  };

  struct Bucket {
    OriginAttributes mAttrs;
    nsTArray<Entry> mEntries;
    TimeStamp mTouched;
  };

  struct NavigationValues {
    OriginAttributes mAttrs;
    nsTArray<nsCString> mValues;
    TimeStamp mTouched;
  };

  ReflectionStore() = default;
  ~ReflectionStore();

  void Init();
  Bucket& TouchBucket(const OriginAttributes& aAttrs,
                      const nsACString& aSiteKey);
  void Prune(Bucket& aBucket);
  void ClearMatching(const nsAString& aPattern);
  void ClearPrivate();

  static void BucketKey(const OriginAttributes& aAttrs,
                        const nsACString& aSiteKey, nsACString& aOut);
  static void OnPrefChanged(const char* aPref, void* aClosure);

  nsClassHashtable<nsCStringHashKey, Bucket> mBuckets;
  nsClassHashtable<nsCStringHashKey, NavigationValues> mNavigation;
};

}  // namespace dom
}  // namespace mozilla

#endif  // mozilla_dom_ReflectionStore_h
