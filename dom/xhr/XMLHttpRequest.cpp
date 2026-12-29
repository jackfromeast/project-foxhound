/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "XMLHttpRequest.h"

#include "XMLHttpRequestMainThread.h"
#include "XMLHttpRequestWorker.h"
#include "mozilla/BasePrincipal.h"
#include "mozilla/Logging.h"
#include "mozilla/StaticPrefs_network.h"
#include "mozilla/dom/FormData.h"
#include "mozilla/dom/URLSearchParams.h"
#include "mozilla/dom/UnionTypes.h"
#include "mozilla/net/CookieJarSettings.h"
#include "nsTaintingUtils.h"

mozilla::LazyLogModule gXMLHttpRequestLog("XMLHttpRequest");

namespace mozilla::dom {

/* static */
already_AddRefed<XMLHttpRequest> XMLHttpRequest::Constructor(
    const GlobalObject& aGlobal, const MozXMLHttpRequestParameters& aParams,
    ErrorResult& aRv) {
  if (NS_IsMainThread()) {
    nsCOMPtr<nsIGlobalObject> global =
        do_QueryInterface(aGlobal.GetAsSupports());
    nsCOMPtr<nsIScriptObjectPrincipal> scriptPrincipal =
        do_QueryInterface(aGlobal.GetAsSupports());
    if (!global || !scriptPrincipal) {
      aRv.Throw(NS_ERROR_FAILURE);
      return nullptr;
    }

    nsCOMPtr<nsICookieJarSettings> cookieJarSettings;
    nsCOMPtr<nsPIDOMWindowInner> window = do_QueryInterface(global);
    nsCOMPtr<nsIPrincipal> principal = scriptPrincipal->GetPrincipal();
    if (window) {
      Document* document = window->GetExtantDoc();
      if (NS_WARN_IF(!document)) {
        aRv.Throw(NS_ERROR_FAILURE);
        return nullptr;
      }

      cookieJarSettings = document->CookieJarSettings();
    } else {
      // We are here because this is a sandbox.
      cookieJarSettings = net::CookieJarSettings::Create(principal);
    }

    RefPtr<XMLHttpRequestMainThread> req = new XMLHttpRequestMainThread(global);
    req->Construct(principal, cookieJarSettings, false);

    bool isAnon = false;
    if (aParams.mMozAnon.WasPassed()) {
      isAnon = aParams.mMozAnon.Value();
    } else {
      isAnon =
          StaticPrefs::network_fetch_systemDefaultsToOmittingCredentials() &&
          (aParams.mMozSystem || principal->IsSystemPrincipal());
    }
    req->InitParameters(isAnon, aParams.mMozSystem);
    return req.forget();
  }

  return XMLHttpRequestWorker::Construct(aGlobal, aParams, aRv);
}

static nsCString AddressOf(nsIURI* aURL) {
  return aURL ? aURL->GetSpecOrDefault() : nsCString();
}

/* static */
void XMLHttpRequest::ReportOpen(nsIURI* aURL, const nsACString& aUsername,
                                const nsACString& aPassword) {
  const nsCString address = AddressOf(aURL);
  const NS_ConvertUTF8toUTF16 argument(address);
  ReportTaintSink(address, "XMLHttpRequest.open(url)");
  ReportTaintSink(aUsername, "XMLHttpRequest.open(username)", argument);
  ReportTaintSink(aPassword, "XMLHttpRequest.open(password)", argument);
}

/* static */
void XMLHttpRequest::ReportRequestHeader(const nsACString& aName,
                                         const nsACString& aValue,
                                         nsIURI* aURL) {
  const NS_ConvertUTF8toUTF16 address(AddressOf(aURL));
  ReportTaintSinkHeader(aValue, "XMLHttpRequest.setRequestHeader(value)",
                        address);
  ReportTaintSink(aName, "XMLHttpRequest.setRequestHeader(name)", address);
}

/* static */
void XMLHttpRequest::ReportBody(
    const DocumentOrBlobOrArrayBufferViewOrArrayBufferOrFormDataOrURLSearchParamsOrUSVString&
        aBody,
    nsIURI* aURL) {
  constexpr char kSink[] = "XMLHttpRequest.send";
  const NS_ConvertUTF8toUTF16 address(AddressOf(aURL));
  if (aBody.IsFormData()) {
    ReportTaintSinkBody(aBody.GetAsFormData(), kSink, address);
  } else if (aBody.IsURLSearchParams()) {
    ReportTaintSinkBody(aBody.GetAsURLSearchParams(), kSink, address);
  } else if (aBody.IsUSVString()) {
    ReportTaintSink(aBody.GetAsUSVString(), kSink, address);
  } else if (aBody.IsArrayBuffer()) {
    ReportTaintSinkBytes(aBody.GetAsArrayBuffer().Obj(), kSink, address);
  } else if (aBody.IsArrayBufferView()) {
    ReportTaintSinkBytes(aBody.GetAsArrayBufferView().Obj(), kSink, address);
  }
}

}  // namespace mozilla::dom
