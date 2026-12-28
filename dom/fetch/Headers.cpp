/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/dom/Headers.h"

#include "mozilla/ErrorResult.h"
#include "mozilla/Preferences.h"
#include "mozilla/dom/WorkerPrivate.h"
#include "nsNetUtil.h"
#include "nsTaintingUtils.h"

namespace mozilla::dom {

NS_IMPL_CYCLE_COLLECTING_ADDREF(Headers)
NS_IMPL_CYCLE_COLLECTING_RELEASE(Headers)
NS_IMPL_CYCLE_COLLECTION_WRAPPERCACHE(Headers, mOwner)

NS_INTERFACE_MAP_BEGIN_CYCLE_COLLECTION(Headers)
  NS_WRAPPERCACHE_INTERFACE_MAP_ENTRY
  NS_INTERFACE_MAP_ENTRY(nsISupports)
NS_INTERFACE_MAP_END

// static
already_AddRefed<Headers> Headers::Constructor(
    const GlobalObject& aGlobal,
    const Optional<ByteStringSequenceSequenceOrByteStringByteStringRecord>&
        aInit,
    ErrorResult& aRv) {
  RefPtr<InternalHeaders> ih = new InternalHeaders();
  RefPtr<Headers> headers = new Headers(aGlobal.GetAsSupports(), ih);

  if (!aInit.WasPassed()) {
    return headers.forget();
  }

  if (aInit.Value().IsByteStringSequenceSequence()) {
    ih->Fill(aInit.Value().GetAsByteStringSequenceSequence(), aRv);
  } else if (aInit.Value().IsByteStringByteStringRecord()) {
    ih->Fill(aInit.Value().GetAsByteStringByteStringRecord(), aRv);
  }

  if (aRv.Failed()) {
    return nullptr;
  }

  return headers.forget();
}

// static
already_AddRefed<Headers> Headers::Constructor(
    const GlobalObject& aGlobal,
    const OwningByteStringSequenceSequenceOrByteStringByteStringRecord& aInit,
    ErrorResult& aRv) {
  nsCOMPtr<nsIGlobalObject> global = do_QueryInterface(aGlobal.GetAsSupports());
  return Create(global, aInit, aRv);
}

/* static */
already_AddRefed<Headers> Headers::Create(
    nsIGlobalObject* aGlobal,
    const OwningByteStringSequenceSequenceOrByteStringByteStringRecord& aInit,
    ErrorResult& aRv) {
  RefPtr<InternalHeaders> ih = new InternalHeaders();
  RefPtr<Headers> headers = new Headers(aGlobal, ih);

  if (aInit.IsByteStringSequenceSequence()) {
    ih->Fill(aInit.GetAsByteStringSequenceSequence(), aRv);
  } else if (aInit.IsByteStringByteStringRecord()) {
    ih->Fill(aInit.GetAsByteStringByteStringRecord(), aRv);
  }

  if (NS_WARN_IF(aRv.Failed())) {
    return nullptr;
  }

  return headers.forget();
}

void Headers::Append(const nsACString& aName, const nsACString& aValue,
                     ErrorResult& aRv) {
  mInternalHeaders->Append(aName, aValue, aRv);
  if (!aRv.Failed()) {
    ReportWritten(aName, aValue);
  }
}

void Headers::Set(const nsACString& aName, const nsACString& aValue,
                  ErrorResult& aRv) {
  mInternalHeaders->Set(aName, aValue, aRv);
  if (!aRv.Failed()) {
    ReportWritten(aName, aValue);
  }
}

/* static */
void Headers::ReportToSinks(const nsACString& aName, const nsACString& aValue,
                            const nsAString& aRequestAddress) {
  ReportTaintSink(aName, "fetch.header(key)", aRequestAddress);
  ReportTaintSinkHeader(aValue, "fetch.header(value)", aRequestAddress);
}

void Headers::ReportWritten(const nsACString& aName,
                            const nsACString& aValue) const {
  if (mRequestAddress.IsVoid()) {
    return;
  }
  // As it is sent, and as those in the second argument of fetch() are told.
  nsAutoCString value;
  NS_TrimHTTPWhitespace(aValue, value);
  ReportToSinks(aName, value, NS_ConvertUTF8toUTF16(mRequestAddress));
}

JSObject* Headers::WrapObject(JSContext* aCx,
                              JS::Handle<JSObject*> aGivenProto) {
  return mozilla::dom::Headers_Binding::Wrap(aCx, this, aGivenProto);
}

Headers::~Headers() = default;

}  // namespace mozilla::dom
