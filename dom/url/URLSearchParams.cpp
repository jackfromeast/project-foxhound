/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/*
 * Modifications Copyright SAP SE. 2019-2021.  All rights reserved.
 */

#include "mozilla/dom/URLSearchParams.h"

#include "mozilla/dom/InputReport.h"
#include "nsTaintingUtils.h"

// clang-format off
#include "mozilla/Encoding.h"
#include "encoding_rs.h"
// clang-format on

#include <new>
#include <utility>

#include "js/StructuredClone.h"
#include "mozilla/ArrayIterator.h"
#include "mozilla/ErrorResult.h"
#include "mozilla/dom/BindingDeclarations.h"
#include "mozilla/dom/Record.h"
#include "mozilla/dom/StructuredCloneHolder.h"
#include "mozilla/dom/URLSearchParamsBinding.h"
#include "nsDOMString.h"
#include "nsError.h"
#include "nsIGlobalObject.h"
#include "nsLiteralString.h"
#include "nsPrintfCString.h"
#include "nsString.h"
#include "nsStringFlags.h"
#include "nsStringIterator.h"
#include "nsStringStream.h"
#include "nsURLHelper.h"

namespace mozilla::dom {

NS_IMPL_CYCLE_COLLECTION_WRAPPERCACHE(URLSearchParams, mParent, mObserver)
NS_IMPL_CYCLE_COLLECTING_ADDREF(URLSearchParams)
NS_IMPL_CYCLE_COLLECTING_RELEASE(URLSearchParams)

NS_INTERFACE_MAP_BEGIN_CYCLE_COLLECTION(URLSearchParams)
  NS_WRAPPERCACHE_INTERFACE_MAP_ENTRY
  NS_INTERFACE_MAP_ENTRY(nsISupports)
NS_INTERFACE_MAP_END

URLSearchParams::URLSearchParams(nsISupports* aParent,
                                 URLSearchParamsObserver* aObserver)
    : mParams(new URLParams()), mParent(aParent), mObserver(aObserver) {}

URLSearchParams::~URLSearchParams() { DeleteAll(); }

JSObject* URLSearchParams::WrapObject(JSContext* aCx,
                                      JS::Handle<JSObject*> aGivenProto) {
  return URLSearchParams_Binding::Wrap(aCx, this, aGivenProto);
}

/* static */
already_AddRefed<URLSearchParams> URLSearchParams::Constructor(
    const GlobalObject& aGlobal,
    const Optional<
        UTF8StringSequenceSequenceOrUTF8StringUTF8StringRecordOrUTF8String>&
        aOptionalInit,
    ErrorResult& aRv) {
  RefPtr<URLSearchParams> sp =
      new URLSearchParams(aGlobal.GetAsSupports(), nullptr);

  // Foxhound: init is optional without a default in the WebIDL, so that a
  // URLSearchParams built with no argument, which a page fills itself, never
  // takes an empty input read as its source.
  if (!aOptionalInit.WasPassed()) {
    return sp.forget();
  }
  const auto& aInit = aOptionalInit.Value();

  if (aInit.IsUTF8String()) {
    const auto& input = aInit.GetAsUTF8String();
    if (StringBeginsWith(input, "?"_ns)) {
      sp->ParseInput(Substring(input, 1, input.Length() - 1));
    } else {
      sp->ParseInput(input);
    }
    if (input.IsEmpty() || input.EqualsLiteral("?") || input.EqualsLiteral("#")) {
      while (const char* source =
                 TakeEmptyLocationSearchRead(aGlobal.GetAsSupports())) {
        sp->mFromEmptySources.AppendElement(source);
      }
    }
  } else if (aInit.IsUTF8StringSequenceSequence()) {
    const Sequence<Sequence<nsCString>>& list =
        aInit.GetAsUTF8StringSequenceSequence();
    for (uint32_t i = 0; i < list.Length(); ++i) {
      const Sequence<nsCString>& item = list[i];
      if (item.Length() != 2) {
        nsPrintfCString err("Expected 2 items in pair but got %zu",
                            item.Length());
        aRv.ThrowTypeError(err);
        return nullptr;
      }
      sp->Append(item[0], item[1]);
    }
  } else if (aInit.IsUTF8StringUTF8StringRecord()) {
    const Record<nsCString, nsCString>& record =
        aInit.GetAsUTF8StringUTF8StringRecord();
    for (auto& entry : record.Entries()) {
      sp->Append(entry.mKey, entry.mValue);
    }
  } else {
    MOZ_CRASH("This should not happen.");
  }

  return sp.forget();
}

void URLSearchParams::ParseInput(const nsACString& aInput) {
  mParams->ParseInput(aInput);
}

uint32_t URLSearchParams::Size() const {
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    ReportRead("size", nullptr, mParams->Length() > 0);
  }
  return mParams->Length();
}

void URLSearchParams::Get(const nsACString& aName, nsACString& aRetval) {
  // Foxhound: the check first, so that the read stays a tail call with input
  // reports off.
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    ReportedGet(aName, aRetval);
    return;
  }
  mParams->Get(aName, aRetval);
}

void URLSearchParams::ReportedGet(const nsACString& aName,
                                  nsACString& aRetval) {
  mParams->Get(aName, aRetval);
  bool present = !aRetval.IsVoid();
  ReportRead("get", &aName, present, present ? &aRetval : nullptr);
}

void URLSearchParams::GetAll(const nsACString& aName,
                             nsTArray<nsCString>& aRetval) {
  mParams->GetAll(aName, aRetval);
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    bool present = !aRetval.IsEmpty();
    ReportRead("getAll", &aName, present, present ? &aRetval[0] : nullptr,
               Nothing(), Some(uint32_t(aRetval.Length())));
  }
}

void URLSearchParams::Set(const nsACString& aName, const nsACString& aValue) {
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    ReportRead("set", &aName, mParams->Has(aName));
  }
  mParams->Set(aName, aValue);
  NotifyObserver();
}

void URLSearchParams::Append(const nsACString& aName,
                             const nsACString& aValue) {
  mParams->Append(aName, aValue);
  NotifyObserver();
}

bool URLSearchParams::Has(const nsACString& aName,
                          const Optional<nsACString>& aValue) {
  if (!aValue.WasPassed()) {
    bool present = mParams->Has(aName);
    if (MOZ_UNLIKELY(InputReportsEnabled())) {
      ReportRead("has", &aName, present);
    }
    return present;
  }
  bool match = mParams->Has(aName, aValue.Value());
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    // Present by the key, as with has(name). The value match is separate.
    ReportRead("has", &aName, mParams->Has(aName), nullptr, Some(match));
  }
  return match;
}

void URLSearchParams::Delete(const nsACString& aName,
                             const Optional<nsACString>& aValue) {
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    ReportRead("delete", &aName, mParams->Has(aName));
  }
  if (!aValue.WasPassed()) {
    mParams->Delete(aName);
    NotifyObserver();
    return;
  }
  mParams->Delete(aName, aValue.Value());
  NotifyObserver();
}

void URLSearchParams::DeleteAll() { mParams->DeleteAll(); }

void URLSearchParams::Serialize(nsACString& aValue) const {
  mParams->Serialize(aValue, true);
}

// TODO(emilio): Allow stringifier attributes with CString return values.
void URLSearchParams::Stringify(nsAString& aValue) const {
  nsAutoCString serialized;
  mParams->Serialize(serialized, true);
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    ReportRead("toString", nullptr, mParams->Length() > 0, &serialized);
  }
  SafeStringTaint taint(serialized.Taint());
  CopyUTF8toUTF16(serialized, aValue);
  aValue.AssignTaint(taint);
}

void URLSearchParams::NotifyObserver() {
  if (mObserver) {
    mObserver->URLSearchParamsUpdated(this);
  }
}

uint32_t URLSearchParams::GetIterableLength() const {
  // Every step of an iteration asks for the length, at the same site, so
  // dedup folds the steps into one record.
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    nsTArray<nsCString> sources;
    CollectInputSources(sources);
    nsTArray<nsCString> names;
    for (uint32_t i = 0; i < mParams->Length(); i++) {
      names.AppendElement(mParams->GetKeyAtIndex(i));
    }
    InputRead read;
    read.mKind = InputReportKind::Enumerate;
    read.mSource = "URLSearchParams";
    read.mOperation = "iterate";
    read.mNamesUTF8 = &names;
    read.mPresent = !names.IsEmpty();
    read.mTaintSources = &sources;
    read.mNeedsAttackerSource = true;
    ReportInputRead(read);
  }
  return mParams->Length();
}

void URLSearchParams::CollectInputSources(nsTArray<nsCString>& aSources) const {
  for (uint32_t i = 0; i < mParams->Length(); i++) {
    CollectAttackerSources(mParams->GetKeyAtIndex(i).Taint(), aSources);
    CollectAttackerSources(mParams->GetValueAtIndex(i).Taint(), aSources);
  }
  // A URL's params are empty when its query is, but its spec still carries
  // the input.
  if (aSources.IsEmpty() && mObserver) {
    mObserver->CollectInputSources(aSources);
  }
  if (aSources.IsEmpty()) {
    for (const char* source : mFromEmptySources) {
      aSources.AppendElement(nsDependentCString(source));
    }
  }
}

void URLSearchParams::ReportRead(const char* aOperation,
                                 const nsACString* aKey, bool aPresent,
                                 const nsACString* aValue,
                                 Maybe<bool> aValueMatch,
                                 Maybe<uint32_t> aCount) const {
  nsTArray<nsCString> sources;
  if (aValue) {
    CollectAttackerSources(aValue->Taint(), sources);
  }
  if (sources.IsEmpty()) {
    CollectInputSources(sources);
  }
  InputRead read;
  read.mSource = "URLSearchParams";
  read.mOperation = aOperation;
  read.mKeyUTF8 = aKey;
  read.mPresent = aPresent;
  read.mValueUTF8 = aValue;
  read.mValueMatch = aValueMatch;
  read.mCount = aCount;
  read.mTaintSources = &sources;
  read.mNeedsAttackerSource = true;
  ReportInputRead(read);
}

const nsACString& URLSearchParams::GetKeyAtIndex(uint32_t aIndex) const {
  return mParams->GetKeyAtIndex(aIndex);
}

const nsACString& URLSearchParams::GetValueAtIndex(uint32_t aIndex) const {
  return mParams->GetValueAtIndex(aIndex);
}

void URLSearchParams::Sort(ErrorResult& aRv) {
  mParams->Sort();
  NotifyObserver();
}

// contentTypeWithCharset can be set to the contentType or
// contentType+charset based on what the spec says.
// See: https://fetch.spec.whatwg.org/#concept-bodyinit-extract
nsresult URLSearchParams::GetSendInfo(nsIInputStream** aBody,
                                      uint64_t* aContentLength,
                                      nsACString& aContentTypeWithCharset,
                                      nsACString& aCharset) const {
  aContentTypeWithCharset.AssignLiteral(
      "application/x-www-form-urlencoded;charset=UTF-8");
  aCharset.AssignLiteral("UTF-8");

  nsAutoCString serialized;
  Serialize(serialized);
  *aContentLength = serialized.Length();
  return NS_NewCStringInputStream(aBody, std::move(serialized));
}

}  // namespace mozilla::dom
