/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/dom/ReflectionStore.h"

#include "mozilla/ClearOnShutdown.h"
#include "mozilla/Preferences.h"
#include "mozilla/Services.h"
#include "mozilla/StaticPtr.h"
#include "mozilla/dom/ReflectionTypes.h"
#include "mozilla/net/NeckoChannelParams.h"
#include "nsIObserverService.h"
#include "nsThreadUtils.h"

namespace mozilla::dom {

namespace {

StaticRefPtr<ReflectionStore> sInstance;

constexpr double kLifetimeSeconds = 2 * 60 * 60;

constexpr const char* kEnablingPrefs[] = {
    "tainting.active",
    "tainting.input_report.enabled",
    "tainting.input_reflection.enabled",
};

constexpr const char* kTopics[] = {
    "clear-origin-attributes-data",
    "last-pb-context-exited",
};

}  // namespace

NS_IMPL_ISUPPORTS(ReflectionStore, nsIObserver, nsISupportsWeakReference)

size_t ReflectionStore::Entry::Bytes() const {
  return mKey.Length() + mValue.Length() + mSubToken.Length() + mUrl.Length();
}

/* static */
ReflectionStore* ReflectionStore::GetOrCreate() {
  if (!NS_IsMainThread() || PastShutdownPhase(ShutdownPhase::XPCOMShutdown)) {
    return nullptr;
  }
  if (!sInstance) {
    sInstance = new ReflectionStore();
    sInstance->Init();
    ClearOnShutdown(&sInstance, ShutdownPhase::XPCOMShutdown);
  }
  return sInstance;
}

void ReflectionStore::Init() {
  if (nsCOMPtr<nsIObserverService> obs = services::GetObserverService()) {
    for (const char* topic : kTopics) {
      obs->AddObserver(this, topic, true);
    }
  }
  for (const char* pref : kEnablingPrefs) {
    Preferences::RegisterCallback(OnPrefChanged, nsDependentCString(pref));
  }
}

ReflectionStore::~ReflectionStore() {
  for (const char* pref : kEnablingPrefs) {
    Preferences::UnregisterCallback(OnPrefChanged, nsDependentCString(pref));
  }
}

/* static */
void ReflectionStore::OnPrefChanged(const char* aPref, void* aClosure) {
  if (sInstance && !InputReflectionsEnabled()) {
    sInstance->ClearAll();
  }
}

NS_IMETHODIMP
ReflectionStore::Observe(nsISupports* aSubject, const char* aTopic,
                         const char16_t* aData) {
  if (!strcmp(aTopic, "clear-origin-attributes-data")) {
    ClearMatching(nsDependentString(aData));
  } else if (!strcmp(aTopic, "last-pb-context-exited")) {
    ClearPrivate();
  }
  return NS_OK;
}

/* static */
void ReflectionStore::BucketKey(const OriginAttributes& aAttrs,
                                const nsACString& aSiteKey, nsACString& aOut) {
  aAttrs.CreateSuffix(aOut);
  aOut.Append('|');
  aOut.Append(aSiteKey);
}

ReflectionStore::Bucket& ReflectionStore::TouchBucket(
    const OriginAttributes& aAttrs, const nsACString& aSiteKey) {
  nsAutoCString key;
  BucketKey(aAttrs, aSiteKey, key);
  if (!mBuckets.Contains(key) && mBuckets.Count() >= kMaxBuckets) {
    nsCString oldest;
    TimeStamp oldestTime;
    for (auto iter = mBuckets.Iter(); !iter.Done(); iter.Next()) {
      if (oldest.IsEmpty() || iter.UserData()->mTouched < oldestTime) {
        oldest = iter.Key();
        oldestTime = iter.UserData()->mTouched;
      }
    }
    mBuckets.Remove(oldest);
  }
  Bucket* bucket = mBuckets.GetOrInsertNew(key);
  bucket->mAttrs = aAttrs;
  bucket->mTouched = TimeStamp::Now();
  Prune(*bucket);
  return *bucket;
}

void ReflectionStore::Prune(Bucket& aBucket) {
  TimeStamp now = TimeStamp::Now();
  TimeDuration lifetime = TimeDuration::FromSeconds(kLifetimeSeconds);
  aBucket.mEntries.RemoveElementsBy(
      [&](const Entry& aEntry) { return now - aEntry.mTime > lifetime; });
  size_t bytes = 0;
  for (size_t i = 0; i < aBucket.mEntries.Length(); i++) {
    bytes += aBucket.mEntries[i].Bytes();
    if (i >= kMaxEntriesPerBucket || bytes > kMaxBytesPerBucket) {
      aBucket.mEntries.TruncateLength(i);
      return;
    }
  }
}

void ReflectionStore::Add(const OriginAttributes& aAttrs,
                          const nsACString& aSiteKey,
                          const nsTArray<net::ReflectionCandidate>& aCandidates,
                          const nsACString& aUrl) {
  if (aCandidates.IsEmpty()) {
    return;
  }
  Bucket& bucket = TouchBucket(aAttrs, aSiteKey);
  TimeStamp now = TimeStamp::Now();
  nsCString url(aUrl);
  for (const net::ReflectionCandidate& candidate : aCandidates) {
    bucket.mEntries.RemoveElementsBy([&](const Entry& aEntry) {
      return aEntry.mKey == candidate.key() &&
             aEntry.mValue == candidate.value();
    });
    Entry entry;
    entry.mKey = candidate.key();
    entry.mKeyCut = candidate.keyCut();
    entry.mValue = candidate.value();
    entry.mSubToken = candidate.subToken();
    entry.mUrl = url;
    entry.mTime = now;
    bucket.mEntries.InsertElementAt(0, std::move(entry));
  }
  Prune(bucket);
}

void ReflectionStore::AddNavigationValues(const OriginAttributes& aAttrs,
                                          const nsTArray<nsCString>& aValues) {
  if (aValues.IsEmpty()) {
    return;
  }
  nsAutoCString key;
  aAttrs.CreateSuffix(key);
  if (!mNavigation.Contains(key) && mNavigation.Count() >= kMaxNavigationSets) {
    nsCString oldest;
    TimeStamp oldestTime;
    for (auto iter = mNavigation.Iter(); !iter.Done(); iter.Next()) {
      if (oldest.IsEmpty() || iter.UserData()->mTouched < oldestTime) {
        oldest = iter.Key();
        oldestTime = iter.UserData()->mTouched;
      }
    }
    mNavigation.Remove(oldest);
  }
  NavigationValues* set = mNavigation.GetOrInsertNew(key);
  set->mAttrs = aAttrs;
  set->mTouched = TimeStamp::Now();
  for (const nsCString& value : aValues) {
    set->mValues.RemoveElement(value);
    set->mValues.InsertElementAt(0, value);
  }
  if (set->mValues.Length() > kMaxNavigationValues) {
    set->mValues.TruncateLength(kMaxNavigationValues);
  }
}

void ReflectionStore::AppendStored(const OriginAttributes& aAttrs,
                                   const nsACString& aSiteKey,
                                   const nsTArray<nsCString>& aSkip,
                                   uint32_t aMax, nsTArray<nsCString>& aUrls,
                                   nsTArray<net::ReflectionCandidate>& aOut) {
  nsAutoCString key;
  BucketKey(aAttrs, aSiteKey, key);
  Bucket* bucket = mBuckets.Get(key);
  if (!bucket) {
    return;
  }
  Prune(*bucket);
  uint32_t added = 0;
  for (const Entry& entry : bucket->mEntries) {
    if (added == aMax) {
      return;
    }
    if (aSkip.Contains(entry.mValue)) {
      continue;
    }
    size_t url = aUrls.IndexOf(entry.mUrl);
    if (url == aUrls.NoIndex) {
      url = aUrls.Length();
      aUrls.AppendElement(entry.mUrl);
    }
    aOut.AppendElement(net::ReflectionCandidate(entry.mKey, entry.mKeyCut,
                                                entry.mValue, entry.mSubToken,
                                                uint32_t(url), false));
    added++;
  }
}

bool ReflectionStore::WasNavigated(const OriginAttributes& aAttrs,
                                   const nsACString& aValue) {
  nsAutoCString key;
  aAttrs.CreateSuffix(key);
  NavigationValues* set = mNavigation.Get(key);
  return set && set->mValues.Contains(aValue);
}

void ReflectionStore::ClearAll() {
  mBuckets.Clear();
  mNavigation.Clear();
}

void ReflectionStore::ClearMatching(const nsAString& aPattern) {
  OriginAttributesPattern pattern;
  if (!pattern.Init(aPattern)) {
    return;
  }
  for (auto iter = mBuckets.Iter(); !iter.Done(); iter.Next()) {
    if (pattern.Matches(iter.UserData()->mAttrs)) {
      iter.Remove();
    }
  }
  for (auto iter = mNavigation.Iter(); !iter.Done(); iter.Next()) {
    if (pattern.Matches(iter.UserData()->mAttrs)) {
      iter.Remove();
    }
  }
}

void ReflectionStore::ClearPrivate() {
  for (auto iter = mBuckets.Iter(); !iter.Done(); iter.Next()) {
    if (iter.UserData()->mAttrs.IsPrivateBrowsing()) {
      iter.Remove();
    }
  }
  for (auto iter = mNavigation.Iter(); !iter.Done(); iter.Next()) {
    if (iter.UserData()->mAttrs.IsPrivateBrowsing()) {
      iter.Remove();
    }
  }
}

}  // namespace mozilla::dom
