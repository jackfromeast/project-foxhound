/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "LSStoredInputs.h"

#include "Taint.h"
#include "mozilla/ClearOnShutdown.h"
#include "mozilla/LinkedList.h"
#include "mozilla/OriginAttributes.h"
#include "mozilla/Services.h"
#include "mozilla/StaticPtr.h"
#include "nsClassHashtable.h"
#include "nsIObserver.h"
#include "nsIObserverService.h"
#include "nsTHashMap.h"
#include "nsTaintingUtils.h"

namespace mozilla::dom::StoredInputs {

namespace {

constexpr uint32_t kMaxValues = 1000;
constexpr size_t kMaxSize = 32 * 1024 * 1024;
// What a step takes with its operation, measured. A range has one or more.
constexpr size_t kStepSize = 512;

// Each read of an item gives this one anew.
constexpr uint32_t kOwnSource = AttackerSourceBit("localStorage.getItem");

struct Item : LinkedListElement<Item> {
  nsCString mOrigin;
  nsString mKey;
  nsString mValue;
  size_t mSize = 0;
};

struct Table {
  // The one that was written last is at the end.
  LinkedList<Item> mByAge;
  nsTHashMap<nsCStringHashKey, nsClassHashtable<nsStringHashKey, Item>>
      mOrigins;
  uint32_t mCount = 0;
  size_t mSize = 0;
};

// None until a page of this process stores an input.
StaticAutoPtr<Table> sTable;

Item* Find(const nsACString& aOrigin, const nsAString& aKey) {
  const auto items = sTable->mOrigins.Lookup(aOrigin);
  return items ? items->Get(aKey) : nullptr;
}

void Remove(const Item& aItem) {
  sTable->mCount--;
  sTable->mSize -= aItem.mSize;
  sTable->mOrigins.Lookup(aItem.mOrigin)->Remove(aItem.mKey);
}

// The end of the last private window takes the values of private windows.
class Observer final : public nsIObserver {
  ~Observer() = default;

 public:
  NS_DECL_ISUPPORTS
  NS_IMETHOD Observe(nsISupports*, const char*, const char16_t*) override {
    Item* next = sTable ? sTable->mByAge.getFirst() : nullptr;
    while (const Item* item = next) {
      next = next->getNext();
      if (OriginAttributes::IsPrivateBrowsing(item->mOrigin)) {
        Remove(*item);
      }
    }
    return NS_OK;
  }
};
NS_IMPL_ISUPPORTS(Observer, nsIObserver)

void MakeTable() {
  sTable = new Table();
  ClearOnShutdown(&sTable);
  if (nsCOMPtr<nsIObserverService> obs = services::GetObserverService()) {
    RefPtr<Observer> observer = new Observer();
    obs->AddObserver(observer, "last-pb-context-exited", false);
  }
}

}  // namespace

uint32_t Store(const nsACString& aOrigin, const nsAString& aKey,
               const nsAString& aValue) {
  MOZ_ASSERT(NS_IsMainThread());
  const bool hasInput =
      (CollectAttackerSourceMask(aValue.Taint()) & ~kOwnSource) != 0;
  if (!sTable) {
    if (!hasInput) {
      return 0;
    }
    MakeTable();
  }
  if (Item* old = Find(aOrigin, aKey)) {
    // A value that a page writes back keeps the flow that it has.
    if (hasInput && old->mValue == aValue &&
        HaveSameInputs(aValue.Taint(), old->mValue.Taint(), kOwnSource)) {
      old->remove();
      sTable->mByAge.insertBack(old);
      return 0;
    }
    Remove(*old);
  }
  if (!hasInput) {
    return 0;
  }

  auto item = MakeUnique<Item>();
  item->mOrigin = aOrigin;
  item->mKey = aKey;
  item->mKey.AssignTaint(EmptyTaint);
  item->mValue = aValue;
  item->mSize = (aKey.Length() + aValue.Length()) * sizeof(char16_t);
  for (TaintRange& range : item->mValue.Taint()) {
    range.flow().shorten();
    item->mSize += range.flow().steps() * kStepSize;
  }
  if (item->mSize > kMaxSize) {
    return 1;
  }
  uint32_t forgotten = 0;
  while (sTable->mCount == kMaxValues ||
         sTable->mSize + item->mSize > kMaxSize) {
    Remove(*sTable->mByAge.getFirst());
    forgotten++;
  }
  sTable->mCount++;
  sTable->mSize += item->mSize;
  sTable->mByAge.insertBack(item.get());
  const nsString key = item->mKey;
  sTable->mOrigins.LookupOrInsert(aOrigin).InsertOrUpdate(key, std::move(item));
  return forgotten;
}

void Clear(const nsACString& aOrigin) {
  if (!sTable) {
    return;
  }
  if (const auto items = sTable->mOrigins.Extract(aOrigin)) {
    for (const auto& item : items->Values()) {
      sTable->mCount--;
      sTable->mSize -= item->mSize;
    }
  }
}

void Restore(const nsACString& aOrigin, const nsAString& aKey,
             nsAString& aValue) {
  const Item* item =
      sTable && !aValue.isTainted() ? Find(aOrigin, aKey) : nullptr;
  if (!item) {
    return;
  }
  if (item->mValue == aValue) {
    aValue.AssignTaint(item->mValue.Taint());
  } else {
    // Another process has written, or the store was cleared from outside.
    Remove(*item);
  }
}

}  // namespace mozilla::dom::StoredInputs
