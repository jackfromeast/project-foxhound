/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/dom/ReflectionChannel.h"

#include <algorithm>

#include "mozilla/BasePrincipal.h"
#include "mozilla/StaticPrefs_tainting.h"
#include "mozilla/StoragePrincipalHelper.h"
#include "mozilla/dom/ReflectionCandidates.h"
#include "mozilla/dom/ReflectionData.h"
#include "mozilla/dom/ReflectionMatcher.h"
#include "mozilla/dom/ReflectionStore.h"
#include "mozilla/dom/ReflectionTypes.h"
#include "mozilla/net/DocumentLoadListener.h"
#include "nsIChannel.h"
#include "nsIChannelEventSink.h"
#include "nsIContentPolicy.h"
#include "nsIDocShell.h"
#include "nsILoadInfo.h"
#include "nsIParentChannel.h"
#include "nsIPrincipal.h"
#include "nsIURI.h"
#include "nsIURIMutator.h"
#include "nsNetUtil.h"
#include "nsQueryObject.h"
#include "nsThreadUtils.h"
#include "nsXULAppAPI.h"

namespace mozilla::dom {

namespace {

constexpr uint32_t kMaxStoredPerSnapshot = kReflectionMaxCandidatesPerUrl;
constexpr uint32_t kMaxPending = 64;

struct Scope {
  nsCOMPtr<nsIURI> mURI;
  nsCOMPtr<nsILoadInfo> mLoadInfo;
  bool mNavigation = false;
};

// Whether the browser itself loads a document. The answer then goes to the
// process of the site that it comes from. The type of a request alone does not
// tell, since a process of a page names it, by a channel or by PFetch.
bool IsNavigation(nsIChannel* aChannel, ExtContentPolicyType aType) {
  if (aType != ExtContentPolicy::TYPE_DOCUMENT &&
      aType != ExtContentPolicy::TYPE_SUBDOCUMENT) {
    return false;
  }
  nsCOMPtr<nsIParentChannel> parentChannel;
  NS_QueryNotificationCallbacks(aChannel, parentChannel);
  RefPtr<net::DocumentLoadListener> listener = do_QueryObject(parentChannel);
  if (listener) {
    return true;
  }
  // A document in the parent process.
  nsCOMPtr<nsIDocShell> docShell;
  NS_QueryNotificationCallbacks(aChannel, docShell);
  return !!docShell;
}

bool InScope(nsIChannel* aChannel, Scope& aScope) {
  if (!InputReflectionsEnabled() || !XRE_IsParentProcess() ||
      !NS_IsMainThread() || !aChannel) {
    return false;
  }
  aChannel->GetURI(getter_AddRefs(aScope.mURI));
  if (!aScope.mURI ||
      !(aScope.mURI->SchemeIs("http") || aScope.mURI->SchemeIs("https"))) {
    return false;
  }
  aScope.mLoadInfo = aChannel->LoadInfo();
  ExtContentPolicyType type = aScope.mLoadInfo->GetExternalContentPolicyType();
  aScope.mNavigation = IsNavigation(aChannel, type);
  bool subresource = type == ExtContentPolicy::TYPE_SCRIPT ||
                     type == ExtContentPolicy::TYPE_XMLHTTPREQUEST ||
                     type == ExtContentPolicy::TYPE_FETCH ||
                     type == ExtContentPolicy::TYPE_BEACON;
  if (!aScope.mNavigation && !subresource) {
    return false;
  }
  nsIPrincipal* triggering = aScope.mLoadInfo->TriggeringPrincipal();
  return aScope.mNavigation || !triggering || !triggering->IsSystemPrincipal();
}

OriginAttributes NetworkAttributes(nsIChannel* aChannel) {
  OriginAttributes attrs;
  StoragePrincipalHelper::GetOriginAttributesForNetworkState(aChannel, attrs);
  return attrs;
}

void RequestUrl(nsIURI* aURI, nsACString& aOut) {
  aOut.Truncate();
  nsCOMPtr<nsIURI> stripped;
  if (NS_SUCCEEDED(NS_MutateURI(aURI)
                       .SetUserPass(""_ns)
                       .SetRef(""_ns)
                       .Finalize(stripped))) {
    (void)stripped->GetSpec(aOut);
  }
  CutReflectionUrl(aOut);
  aOut.Taint().clear();
}

// A request of a worker, or of a window with keepalive, comes from the parent
// itself. FetchParent compares the process that asked for it.
bool RequesterIsSameSite(nsILoadInfo* aLoadInfo, const nsACString& aSiteKey,
                         const OriginAttributes& aAttrs) {
  nsIPrincipal* loading = aLoadInfo->GetLoadingPrincipal();
  if (!loading) {
    return false;
  }
  nsCOMPtr<nsIURI> uri = loading->GetURI();
  if (!uri) {
    return false;
  }
  nsAutoCString site;
  ReflectionSiteKey(uri, site);
  nsAutoCString remoteType;
  return site == aSiteKey &&
         NS_SUCCEEDED(aLoadInfo->GetTriggeringRemoteType(remoteType)) &&
         ReflectionProcessCanHold(remoteType, loading, aAttrs);
}

void AddValueAndSubToken(const nsACString& aValue, nsTArray<nsCString>& aOut) {
  aOut.AppendElement(aValue);
  nsAutoCString subToken;
  ReflectionSubToken(aValue, subToken);
  if (!subToken.IsEmpty()) {
    aOut.AppendElement(subToken);
  }
}

// Values of the fragment, parsed as form pairs after its first '?' if any.
void AppendFragmentValues(nsIURI* aURI, nsTArray<nsCString>& aOut) {
  nsAutoCString ref;
  if (NS_FAILED(aURI->GetRef(ref)) || ref.IsEmpty()) {
    return;
  }
  int32_t question = ref.FindChar('?');
  nsTArray<std::pair<nsCString, nsCString>> pairs;
  ParseReflectionQuery(
      question < 0 ? nsCString(ref) : nsCString(Substring(ref, question + 1)),
      pairs);
  uint32_t minLength = ReflectionMinLength();
  uint32_t examined =
      std::min<uint32_t>(pairs.Length(), kReflectionMaxPairsPerUrl);
  uint32_t added = 0;
  for (uint32_t i = 0;
       i < examined && added < kReflectionMaxCandidatesPerUrl; i++) {
    const auto& [key, value] = pairs[i];
    if (!key.IsEmpty() && IsReflectionCandidateValue(value, aURI, minLength)) {
      AddValueAndSubToken(value, aOut);
      added++;
    }
  }
}

// Tier 0 and, where allowed, Tier 2 of a response. urls[0] is the request.
// Returns the number of Tier 0 candidates, which come first. A stored
// candidate can share URL index 0, so the index does not tell the tiers apart.
uint32_t BuildCandidates(nsIChannel* aChannel, const Scope& aScope,
                         net::ReflectionLoadData& aOut) {
  nsAutoCString url;
  RequestUrl(aScope.mURI, url);
  aOut.urls().AppendElement(url);
  aOut.droppedCandidates() =
      AppendQueryCandidates(aScope.mURI, 0, aOut.candidates());
  if (aScope.mNavigation && StaticPrefs::tainting_input_reflection_path()) {
    aOut.droppedCandidates() += AppendPathCandidates(
        aScope.mURI, 0,
        kReflectionMaxCandidatesPerUrl - aOut.candidates().Length(),
        aOut.candidates());
  }
  aOut.droppedCandidates() += AppendAddressCandidates(
      aScope.mURI, 0,
      kReflectionMaxCandidatesPerUrl - aOut.candidates().Length(),
      aOut.candidates());
  uint32_t own = aOut.candidates().Length();
  nsAutoCString site;
  ReflectionSiteKey(aScope.mURI, site);
  const OriginAttributes attrs = NetworkAttributes(aChannel);
  if (!aScope.mNavigation &&
      !RequesterIsSameSite(aScope.mLoadInfo, site, attrs)) {
    return own;
  }
  ReflectionStore* store = ReflectionStore::GetOrCreate();
  if (!store) {
    return own;
  }
  nsTArray<nsCString> skip;
  for (const net::ReflectionCandidate& candidate : aOut.candidates()) {
    skip.AppendElement(candidate.value());
  }
  size_t firstStoredUrl = aOut.urls().Length();
  store->AppendStored(attrs, site, skip, kMaxStoredPerSnapshot, aOut.urls(),
                      aOut.candidates());
  for (size_t i = firstStoredUrl; i < aOut.urls().Length(); i++) {
    if (!ReflectionSameOrigin(aOut.urls()[i], aScope.mURI)) {
      nsCOMPtr<nsIURI> stored;
      if (NS_SUCCEEDED(NS_NewURI(getter_AddRefs(stored), aOut.urls()[i]))) {
        ReflectionOriginAndPath(stored, aOut.urls()[i]);
      } else {
        aOut.urls()[i].Truncate();
      }
    }
  }
  return own;
}

// Taint is for values an attacker can hand over in a link: the response's
// own query when it is a navigation, a subresource value that a navigation
// URL also carried, and stored values only when taint_stored is on.
void SetTaintFlags(nsIChannel* aChannel, const Scope& aScope,
                   uint32_t aOwnCandidates, net::ReflectionLoadData& aData) {
  ReflectionStore* store = ReflectionStore::GetOrCreate();
  OriginAttributes attrs = NetworkAttributes(aChannel);
  bool taintStored = StaticPrefs::tainting_input_reflection_taint_stored();
  for (uint32_t i = 0; i < aData.candidates().Length(); i++) {
    net::ReflectionCandidate& candidate = aData.candidates()[i];
    if (i >= aOwnCandidates) {
      candidate.taint() = taintStored;
    } else if (aScope.mNavigation) {
      candidate.taint() = !candidate.path() ||
                          StaticPrefs::tainting_input_reflection_path_taint();
    } else {
      candidate.taint() =
          store && (store->WasNavigated(attrs, candidate.value()) ||
                    (!candidate.subToken().IsEmpty() &&
                     store->WasNavigated(attrs, candidate.subToken())));
    }
  }
}

uint32_t UrlIndex(nsTArray<nsCString>& aUrls, const nsACString& aUrl) {
  size_t index = aUrls.IndexOf(aUrl);
  if (index == aUrls.NoIndex) {
    index = aUrls.Length();
    aUrls.AppendElement(aUrl);
  }
  return uint32_t(index);
}

// Copies the pending reflections of aFrom into aTo, re-indexing their URLs.
void CopyPending(const ReflectionData* aFrom, net::ReflectionLoadData& aTo) {
  if (!aFrom) {
    return;
  }
  aTo.droppedPending() += aFrom->Data().droppedPending();
  aTo.droppedCandidates() += aFrom->Data().droppedCandidates();
  for (const net::PendingReflection& pending : aFrom->Data().pending()) {
    net::PendingReflection copy(pending);
    copy.url() = UrlIndex(aTo.urls(), aFrom->Url(pending.url()));
    aTo.pending().AppendElement(std::move(copy));
  }
}

void SetData(nsILoadInfo* aLoadInfo, net::ReflectionLoadData&& aData) {
  if (aData.candidates().IsEmpty() && aData.pending().IsEmpty() &&
      aData.droppedPending() == 0 && aData.droppedCandidates() == 0) {
    aLoadInfo->SetReflectionData(nullptr);
    return;
  }
  RefPtr<ReflectionData> data = new ReflectionData(std::move(aData));
  aLoadInfo->SetReflectionData(data);
}

void ScanHeader(const ReflectionMatcher& aMatcher,
                const net::ReflectionLoadData& aCandidates,
                const nsACString& aHeader, ReflectionWhere aWhere,
                net::ReflectionLoadData& aOut) {
  if (aHeader.IsEmpty()) {
    return;
  }
  nsTArray<ReflectionMatcher::Match> matches;
  aMatcher.Scan(Span(aHeader.BeginReading(), aHeader.Length()), 0, matches);
  for (const ReflectionMatcher::Match& match : matches) {
    nsDependentCSubstring canary(aHeader, match.mBegin,
                                 match.mEnd - match.mBegin);
    bool matchEcho = false;
    for (const ReflectionMatcher::Owner& owner :
         aMatcher.Owners(match.mNeedle)) {
      matchEcho |= IsReflectionUrlEcho(
          Span(aHeader.BeginReading(), aHeader.Length()), match.mBegin,
          aCandidates.candidates()[owner.mCandidate], false);
    }
    for (const ReflectionMatcher::Owner& owner :
         aMatcher.Owners(match.mNeedle)) {
      const net::ReflectionCandidate& candidate =
          aCandidates.candidates()[owner.mCandidate];
      uint32_t url = UrlIndex(aOut.urls(), aCandidates.urls()[candidate.url()]);
      bool urlEcho = candidate.path() && matchEcho;
      bool duplicate = false;
      for (const net::PendingReflection& pending : aOut.pending()) {
        duplicate |= pending.key() == candidate.key() &&
                     pending.canary() == canary && pending.where() == aWhere &&
                     pending.url() == url && pending.urlEcho() == urlEcho;
      }
      if (duplicate) {
        continue;
      }
      if (aOut.pending().Length() >= kMaxPending) {
        aOut.droppedPending()++;
        continue;
      }
      nsCString copy(canary);
      copy.Taint().clear();
      aOut.pending().AppendElement(net::PendingReflection(
          candidate.key(), candidate.keyCut(), copy, aWhere, url, urlEcho));
    }
  }
}

}  // namespace

void ReflectionOnOpen(nsIChannel* aChannel) {
  Scope scope;
  if (!InScope(aChannel, scope)) {
    return;
  }
  ReflectionStore* store = ReflectionStore::GetOrCreate();
  if (!store) {
    return;
  }
  nsTArray<net::ReflectionCandidate> candidates;
  AppendQueryCandidates(scope.mURI, 0, candidates);
  OriginAttributes attrs = NetworkAttributes(aChannel);
  if (!candidates.IsEmpty()) {
    nsAutoCString site;
    ReflectionSiteKey(scope.mURI, site);
    nsAutoCString url;
    RequestUrl(scope.mURI, url);
    store->Add(attrs, site, candidates, url);
  }
  if (scope.mNavigation) {
    AppendAddressCandidates(scope.mURI, 0, kReflectionMaxCandidatesPerUrl,
                            candidates);
    nsTArray<nsCString> values;
    for (const net::ReflectionCandidate& candidate : candidates) {
      AddValueAndSubToken(candidate.value(), values);
    }
    AppendFragmentValues(scope.mURI, values);
    if (StaticPrefs::tainting_input_reflection_path() &&
        StaticPrefs::tainting_input_reflection_path_taint()) {
      nsTArray<net::ReflectionCandidate> path;
      AppendPathCandidates(scope.mURI, 0, kReflectionMaxPathCandidatesPerUrl,
                           path);
      for (const net::ReflectionCandidate& candidate : path) {
        AddValueAndSubToken(candidate.value(), values);
      }
    }
    store->AddNavigationValues(attrs, values);
  }
}

void ReflectionOnResponseHeaders(nsIChannel* aChannel,
                                 const nsACString& aLocation,
                                 const nsACString& aRefresh,
                                 const nsACString& aSetCookie) {
  Scope scope;
  if ((aLocation.IsEmpty() && aRefresh.IsEmpty() && aSetCookie.IsEmpty()) ||
      !InScope(aChannel, scope)) {
    return;
  }
  net::ReflectionLoadData candidates;
  const uint32_t own = BuildCandidates(aChannel, scope, candidates);
  // The body of an answer is searched for the same values, and counts what it
  // leaves out. A redirect has none.
  const uint32_t leftOut =
      aLocation.IsEmpty() ? 0 : candidates.droppedCandidates();
  if (candidates.candidates().IsEmpty() && leftOut == 0) {
    return;
  }
  // The matcher keeps a value that gives taint within one that gives none.
  SetTaintFlags(aChannel, scope, own, candidates);
  ReflectionMatcher matcher(candidates.candidates());
  net::ReflectionLoadData data;
  data.droppedCandidates() = leftOut;
  RefPtr<ReflectionData> existing = scope.mLoadInfo->GetReflectionData();
  CopyPending(existing, data);
  ScanHeader(matcher, candidates, aLocation, ReflectionWhere::Location, data);
  ScanHeader(matcher, candidates, aRefresh, ReflectionWhere::Refresh, data);
  ScanHeader(matcher, candidates, aSetCookie, ReflectionWhere::SetCookie, data);
  SetData(scope.mLoadInfo, std::move(data));
}

void ReflectionOnRedirect(nsIURI* aOldURI, nsIURI* aNewURI,
                          uint32_t aRedirectFlags, nsILoadInfo* aNewLoadInfo) {
  if (!InputReflectionsEnabled() || !aNewLoadInfo) {
    return;
  }
  RefPtr<ReflectionData> existing = aNewLoadInfo->GetReflectionData();
  if (!existing) {
    return;
  }
  bool crossOrigin =
      !(aRedirectFlags & nsIChannelEventSink::REDIRECT_INTERNAL) &&
      !ReflectionSameOrigin(aOldURI, aNewURI);
  net::ReflectionLoadData data;
  data.droppedPending() = existing->Data().droppedPending();
  data.droppedCandidates() = existing->Data().droppedCandidates();
  for (const net::PendingReflection& pending : existing->Data().pending()) {
    nsAutoCString url(existing->Url(pending.url()));
    if (crossOrigin) {
      if (pending.where() != ReflectionWhere::Location ||
          !StaticPrefs::tainting_input_reflection_cross_origin_redirects()) {
        continue;
      }
      nsCOMPtr<nsIURI> uri;
      if (NS_FAILED(NS_NewURI(getter_AddRefs(uri), url))) {
        continue;
      }
      ReflectionOriginAndPath(uri, url);
    }
    net::PendingReflection copy(pending);
    copy.url() = UrlIndex(data.urls(), url);
    data.pending().AppendElement(std::move(copy));
  }
  SetData(aNewLoadInfo, std::move(data));
}

void ReflectionOnStartRequest(nsIChannel* aChannel,
                              const nsACString& aContentType) {
  Scope scope;
  if (!InScope(aChannel, scope)) {
    return;
  }
  net::ReflectionLoadData data;
  bool media = StringBeginsWith(aContentType, "image/"_ns) ||
               StringBeginsWith(aContentType, "audio/"_ns) ||
               StringBeginsWith(aContentType, "video/"_ns) ||
               StringBeginsWith(aContentType, "font/"_ns);
  uint32_t own = media ? 0 : BuildCandidates(aChannel, scope, data);
  SetTaintFlags(aChannel, scope, own, data);
  RefPtr<ReflectionData> existing = scope.mLoadInfo->GetReflectionData();
  CopyPending(existing, data);
  SetData(scope.mLoadInfo, std::move(data));
}

}  // namespace mozilla::dom
