/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/*
 * Modifications Copyright SAP SE. 2019-2021.  All rights reserved.
 */

#include "URL.h"

#include "MainThreadUtils.h"
#include "TaintUTF8.h"
#include "URLMainThread.h"
#include "URLWorker.h"
#include "mozilla/RefPtr.h"
#include "mozilla/dom/BindingUtils.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/InputReport.h"
#include "nsASCIIMask.h"
#include "nsContentUtils.h"
#include "nsIURIMutator.h"
#include "nsJSUtils.h"
#include "nsNetUtil.h"
#include "nsTaintingUtils.h"
#include "nsURLHelper.h"

namespace mozilla::dom {

NS_IMPL_CYCLE_COLLECTION_WRAPPERCACHE(URL, mParent, mSearchParams)

NS_IMPL_CYCLE_COLLECTING_ADDREF(URL)
NS_IMPL_CYCLE_COLLECTING_RELEASE(URL)

NS_INTERFACE_MAP_BEGIN_CYCLE_COLLECTION(URL)
  NS_WRAPPERCACHE_INTERFACE_MAP_ENTRY
  NS_INTERFACE_MAP_ENTRY(nsISupports)
NS_INTERFACE_MAP_END

JSObject* URL::WrapObject(JSContext* aCx, JS::Handle<JSObject*> aGivenProto) {
  return URL_Binding::Wrap(aCx, this, aGivenProto);
}

// Foxhound: how long the page takes a text to be that a parser is about to read.
static uint32_t LengthOfInput(const nsACString& aText) {
  return aText.isTainted() ? TaintUTF16Length(std::string_view(
                                 aText.BeginReading(), aText.Length()))
                           : 0;
}

// Foxhound: the taint of a base goes into the URLs on it, with the step that
// makes them.
static nsresult NewBaseURI(nsIURI** aResult, const nsACString& aBase,
                           const char* aOperation) {
  if (!aBase.isTainted()) {
    return NS_NewURI(aResult, aBase);
  }
  nsAutoCString base(aBase);
  MarkTaintOperation(base, aOperation, LengthOfInput(aBase));
  return NS_NewURI(aResult, base);
}

/* static */
already_AddRefed<URL> URL::Constructor(const GlobalObject& aGlobal,
                                       const nsACString& aURL,
                                       const Optional<nsACString>& aBase,
                                       ErrorResult& aRv) {
  if (aBase.WasPassed()) {
    return Constructor(aGlobal.GetAsSupports(), aURL, aBase.Value(), aRv);
  }

  return Constructor(aGlobal.GetAsSupports(), aURL, nullptr, aRv);
}

/* static */
already_AddRefed<URL> URL::Constructor(nsISupports* aParent,
                                       const nsACString& aURL,
                                       const nsACString& aBase,
                                       ErrorResult& aRv) {
  nsCOMPtr<nsIURI> baseUri;
  nsresult rv = NewBaseURI(getter_AddRefs(baseUri), aBase, "URL");
  if (NS_WARN_IF(NS_FAILED(rv))) {
    if (InputReportsEnabled()) {
      ReportInvalidURL(aBase);
    }
    aRv.ThrowTypeError<MSG_INVALID_URL>(aBase);
    return nullptr;
  }

  return Constructor(aParent, aURL, baseUri, aRv);
}

/* static */
already_AddRefed<URL> URL::Constructor(nsISupports* aParent,
                                       const nsACString& aURL, nsIURI* aBase,
                                       ErrorResult& aRv) {

  // Foxhound: copy string to allow propagating taint information
  nsAutoCString urlStr(aURL);
  urlStr.AssignTaint(aURL.Taint());
  MarkTaintOperation(urlStr, "URL", LengthOfInput(aURL));

  nsCOMPtr<nsIURI> uri;
  nsresult rv = NS_NewURI(getter_AddRefs(uri), urlStr, nullptr, aBase);
  if (NS_FAILED(rv)) {
    // No need to warn in this case. It's common to use the URL constructor
    // to determine if a URL is valid and an exception will be propagated.
    if (InputReportsEnabled()) {
      ReportInvalidURL(aURL);
    }
    aRv.ThrowTypeError<MSG_INVALID_URL>(aURL);
    return nullptr;
  }

  return MakeAndAddRef<URL>(aParent, std::move(uri));
}

already_AddRefed<URL> URL::FromURI(GlobalObject& aGlobal, nsIURI* aURI) {
  return MakeAndAddRef<URL>(aGlobal.GetAsSupports(), aURI);
}

void URL::CreateObjectURL(const GlobalObject& aGlobal,
                          const BlobOrMediaSource& aObj, nsACString& aResult,
                          ErrorResult& aRv) {
  if (NS_IsMainThread()) {
    URLMainThread::CreateObjectURL(aGlobal, aObj, aResult, aRv);
  } else {
    URLWorker::CreateObjectURL(aGlobal, aObj, aResult, aRv);
  }
}

void URL::RevokeObjectURL(const GlobalObject& aGlobal, const nsACString& aURL,
                          ErrorResult& aRv) {
  if (aURL.Contains('#')) {
    // Don't revoke URLs that contain fragments.
    return;
  }

  if (NS_IsMainThread()) {
    URLMainThread::RevokeObjectURL(aGlobal, aURL, aRv);
  } else {
    URLWorker::RevokeObjectURL(aGlobal, aURL, aRv);
  }
}

bool URL::IsBoundToBlob(const GlobalObject& aGlobal, const nsACString& aURL,
                        ErrorResult& aRv) {
  if (NS_IsMainThread()) {
    return URLMainThread::IsBoundToBlob(aGlobal, aURL, aRv);
  }
  return URLWorker::IsBoundToBlob(aGlobal, aURL, aRv);
}

already_AddRefed<nsIURI> URL::ParseURI(const nsACString& aURL,
                                       const Optional<nsACString>& aBase) {
  nsCOMPtr<nsIURI> baseUri;
  nsCOMPtr<nsIURI> uri;

  if (aBase.WasPassed()) {
    nsresult rv =
        NewBaseURI(getter_AddRefs(baseUri), aBase.Value(), "URL.parse");
    if (NS_FAILED(rv)) {
      return nullptr;
    }
  }

  nsAutoCString urlStr(aURL);
  MarkTaintOperation(urlStr, "URL.parse", aURL, LengthOfInput(aURL));
  nsresult rv = NS_NewURI(getter_AddRefs(uri), urlStr, nullptr, baseUri);
  if (NS_FAILED(rv)) {
    return nullptr;
  }

  return uri.forget();
};

already_AddRefed<URL> URL::Parse(const GlobalObject& aGlobal,
                                 const nsACString& aURL,
                                 const Optional<nsACString>& aBase) {
  nsCOMPtr<nsIURI> uri = ParseURI(aURL, aBase);
  if (!uri) {
    return nullptr;
  }
  return MakeAndAddRef<URL>(aGlobal.GetAsSupports(), std::move(uri));
}

bool URL::CanParse(const GlobalObject& aGlobal, const nsACString& aURL,
                   const Optional<nsACString>& aBase) {
  nsCOMPtr<nsIURI> uri = ParseURI(aURL, aBase);
  return !!uri;
}

already_AddRefed<URLSearchParams> URL::SearchParams() {
  CreateSearchParamsIfNeeded();
  return do_AddRef(mSearchParams);
}

void URL::CreateSearchParamsIfNeeded() {
  if (!mSearchParams) {
    mSearchParams = new URLSearchParams(mParent, this);
    UpdateURLSearchParams();
  }
}

void URL::SetSearch(const nsACString& aSearch) {
  SetSearchInternal(aSearch);
  UpdateURLSearchParams();
}

// Foxhound: an empty search or hash of a URL built from input, such as
// new URL(location.href).search, holds no taint, so the read is noted for the
// URLSearchParams that may be built from it (TakeEmptyLocationSearchRead).
void URL::NoteEmptyPartOfInputURL() const {
  if (!NS_IsMainThread() || !mParent) {
    return;
  }
  nsAutoCString spec;
  if (!mURI || NS_FAILED(mURI->GetSpec(spec)) || !spec.Taint().hasTaint()) {
    return;
  }
  nsTArray<nsCString> sources;
  CollectAttackerSources(spec.Taint(), sources);
  if (sources.IsEmpty()) {
    return;
  }
  static const char* const kNames[] = {
      "location.href",  "location.search",      "location.hash",
      "document.URL",   "document.documentURI", "document.baseURI",
      "document.referrer"};
  const char* name = "location.href";
  for (const char* known : kNames) {
    if (sources[0].Equals(known)) {
      name = known;
      break;
    }
  }
  NoteEmptyLocationSearchRead(mParent, name);
}

void URL::CollectInputSources(nsTArray<nsCString>& aSources) {
  nsAutoCString spec;
  if (mURI && NS_SUCCEEDED(mURI->GetSpec(spec))) {
    CollectAttackerSources(spec.Taint(), aSources);
  }
}

void URL::URLSearchParamsUpdated(URLSearchParams* aSearchParams) {
  MOZ_ASSERT(mSearchParams);
  MOZ_ASSERT(mSearchParams == aSearchParams);

  nsAutoCString search;
  mSearchParams->Serialize(search);
  SetSearchInternal(search);
}

#define URL_GETTER(value, func) \
  MOZ_ASSERT(mURI);             \
  mURI->func(value);

void URL::GetHref(nsACString& aHref) const {
  URL_GETTER(aHref, GetSpec);
  ReportRead("href", aHref);
}

void URL::ReportRead(const char* aOperation, const nsACString& aValue) const {
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    ReportURLRead("URL", aOperation, aValue, mURI);
  }
}

void URL::SetHref(const nsACString& aHref, ErrorResult& aRv) {
  nsCOMPtr<nsIURI> uri;
  nsresult rv = NS_NewURI(getter_AddRefs(uri), aHref);
  if (NS_FAILED(rv)) {
    aRv.ThrowTypeError<MSG_INVALID_URL>(aHref);
    return;
  }

  mURI = std::move(uri);
  UpdateURLSearchParams();
}

void URL::GetOrigin(nsACString& aOrigin) const {
  nsresult rv =
      nsContentUtils::GetWebExposedOriginSerialization(URI(), aOrigin);
  if (NS_WARN_IF(NS_FAILED(rv))) {
    aOrigin.Truncate();
  }
  // Foxhound: the origin is serialized from the principal, which holds no
  // taint; it starts the spec, whose taint it takes.
  nsAutoCString spec;
  if (!aOrigin.IsEmpty() && NS_SUCCEEDED(URI()->GetSpec(spec)) &&
      spec.Taint().hasTaint() && StringBeginsWith(spec, aOrigin)) {
    aOrigin.AssignTaint(spec.Taint().safeSubTaint(0, aOrigin.Length()));
    MarkTaintOperation(aOrigin, "URL.origin");
  }
  ReportRead("origin", aOrigin);
}

void URL::GetProtocol(nsACString& aProtocol) const {
  URL_GETTER(aProtocol, GetScheme);
  aProtocol.Append(char16_t(':'));
  ReportRead("protocol", aProtocol);
}

void URL::SetProtocol(const nsACString& aProtocol) {
  nsCOMPtr<nsIURI> uri(URI());
  if (!uri) {
    return;
  }
  uri = net::TryChangeProtocol(uri, aProtocol);
  if (!uri) {
    return;
  }
  mURI = std::move(uri);
}

void URL::GetUsername(nsACString& aUsername) const {
  URL_GETTER(aUsername, GetUsername);
  ReportRead("username", aUsername);
}

void URL::SetUsername(const nsACString& aUsername) {
  MOZ_ASSERT(mURI);
  (void)NS_MutateURI(mURI).SetUsername(aUsername).Finalize(mURI);
}

void URL::GetPassword(nsACString& aPassword) const {
  URL_GETTER(aPassword, GetPassword);
  ReportRead("password", aPassword);
}

void URL::SetPassword(const nsACString& aPassword) {
  MOZ_ASSERT(mURI);

  (void)NS_MutateURI(mURI).SetPassword(aPassword).Finalize(mURI);
}

void URL::GetHost(nsACString& aHost) const {
  URL_GETTER(aHost, GetHostPort);
  ReportRead("host", aHost);
}

void URL::SetHost(const nsACString& aHost) {
  MOZ_ASSERT(mURI);
  (void)NS_MutateURI(mURI).SetHostPort(aHost).Finalize(mURI);
}

void URL::GetHostname(nsACString& aHostname) const {
  MOZ_ASSERT(mURI);
  aHostname.Truncate();
  nsContentUtils::GetHostOrIPv6WithBrackets(mURI, aHostname);
  ReportRead("hostname", aHostname);
}

void URL::SetHostname(const nsACString& aHostname) {
  MOZ_ASSERT(mURI);

  // nsStandardURL returns NS_ERROR_UNEXPECTED for an empty hostname
  // The return code is silently ignored
  (void)NS_MutateURI(mURI).SetHost(aHostname).Finalize(mURI);
}

void URL::GetPort(nsACString& aPort) const {
  MOZ_ASSERT(mURI);
  net_GetPortText(mURI, aPort);
  ReportRead("port", aPort);
}

void URL::SetPort(const nsACString& aPort) {
  nsresult rv;
  nsAutoCString portStr(aPort);
  int32_t port = -1;

  // nsIURI uses -1 as default value.
  portStr.StripTaggedASCII(ASCIIMask::MaskCRLFTab());
  if (!portStr.IsEmpty()) {
    // To be valid, the port must start with an ASCII digit.
    // (nsACString::ToInteger ignores leading junk, so check before calling.)
    if (!IsAsciiDigit(portStr[0])) {
      return;
    }
    port = portStr.ToInteger(&rv);
    if (NS_FAILED(rv)) {
      return;
    }
  }

  (void)net_SetPort(mURI, port, portStr);
}

void URL::GetPathname(nsACString& aPathname) const {
  MOZ_ASSERT(mURI);
  // Do not throw!  Not having a valid URI or URL should result in an empty
  // string.
  mURI->GetFilePath(aPathname);
  MarkTaintOperation(aPathname, "URL.pathname");
  ReportRead("pathname", aPathname);
}

void URL::SetPathname(const nsACString& aPathname) {
  MOZ_ASSERT(mURI);

  // Do not throw!
  (void)NS_MutateURI(mURI).SetFilePath(aPathname).Finalize(mURI);
}

void URL::GetSearch(nsACString& aSearch) const {
  MOZ_ASSERT(mURI);

  aSearch.Truncate();

  // Do not throw!  Not having a valid URI or URL should result in an empty
  // string.

  nsresult rv;
  rv = mURI->GetQuery(aSearch);
  if (NS_SUCCEEDED(rv) && !aSearch.IsEmpty()) {
    aSearch.Insert('?', 0);
    MarkTaintOperation(aSearch, "URL.search");
  } else {
    NoteEmptyPartOfInputURL();
  }
  ReportRead("search", aSearch);
}

void URL::GetHash(nsACString& aHash) const {
  MOZ_ASSERT(mURI);
  aHash.Truncate();
  nsresult rv = mURI->GetRef(aHash);
  if (NS_SUCCEEDED(rv) && !aHash.IsEmpty()) {
    aHash.Insert('#', 0);
    MarkTaintOperation(aHash, "URL.hash");
  } else {
    NoteEmptyPartOfInputURL();
  }
  ReportRead("hash", aHash);
}

void URL::SetHash(const nsACString& aHash) {
  MOZ_ASSERT(mURI);

  (void)NS_MutateURI(mURI).SetRef(aHash).Finalize(mURI);
}

void URL::SetSearchInternal(const nsACString& aSearch) {
  MOZ_ASSERT(mURI);

  // Ignore failures to be compatible with NS4.
  (void)NS_MutateURI(mURI).SetQuery(aSearch).Finalize(mURI);
}

void URL::UpdateURLSearchParams() {
  if (!mSearchParams) {
    return;
  }

  nsAutoCString search;
  nsresult rv = URI()->GetQuery(search);
  if (NS_WARN_IF(NS_FAILED(rv))) {
    search.Truncate();
  }

  mSearchParams->ParseInput(search);
}

nsIURI* URL::URI() const {
  MOZ_ASSERT(mURI);
  return mURI;
}

}  // namespace mozilla::dom
