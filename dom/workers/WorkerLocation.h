/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_location_h_
#define mozilla_dom_location_h_

#include "WorkerCommon.h"
#include "WorkerPrivate.h"
#include "nsReadableUtils.h"
#include "nsWrapperCache.h"

namespace mozilla::dom {

class WorkerLocation final : public nsWrapperCache {
  nsString mHref;
  nsString mProtocol;
  nsString mHost;
  nsString mHostname;
  nsString mPort;
  nsString mPathname;
  nsString mSearch;
  nsString mHash;
  nsString mOrigin;

  WorkerLocation(const nsAString& aHref, const nsAString& aProtocol,
                 const nsAString& aHost, const nsAString& aHostname,
                 const nsAString& aPort, const nsAString& aPathname,
                 const nsAString& aSearch, const nsAString& aHash,
                 const nsAString& aOrigin)
      : mHref(aHref),
        mProtocol(aProtocol),
        mHost(aHost),
        mHostname(aHostname),
        mPort(aPort),
        mPathname(aPathname),
        mSearch(aSearch),
        mHash(aHash),
        mOrigin(aOrigin) {
    MOZ_COUNT_CTOR(WorkerLocation);
  }

  MOZ_COUNTED_DTOR(WorkerLocation)

 public:
  NS_INLINE_DECL_CYCLE_COLLECTING_NATIVE_REFCOUNTING(WorkerLocation)
  NS_DECL_CYCLE_COLLECTION_NATIVE_WRAPPERCACHE_CLASS(WorkerLocation)

  static already_AddRefed<WorkerLocation> Create(
      WorkerPrivate::LocationInfo& aInfo);

  virtual JSObject* WrapObject(JSContext* aCx,
                               JS::Handle<JSObject*> aGivenProto) override;

  nsISupports* GetParentObject() const { return nullptr; }

  // Foxhound: each getter is a source and an input.
  void Stringify(nsString& aHref) const { GetHref(aHref); }
  void GetHref(nsString& aHref) const {
    Read(mHref, aHref, "WorkerLocation.href", OriginLength());
  }
  void GetProtocol(nsString& aProtocol) const {
    Read(mProtocol, aProtocol, "WorkerLocation.protocol");
  }
  void GetHost(nsString& aHost) const { Read(mHost, aHost, "WorkerLocation.host"); }
  void GetHostname(nsString& aHostname) const {
    Read(mHostname, aHostname, "WorkerLocation.hostname");
  }
  void GetPort(nsString& aPort) const { Read(mPort, aPort, "WorkerLocation.port"); }
  void GetPathname(nsString& aPathname) const {
    Read(mPathname, aPathname, "WorkerLocation.pathname");
  }
  void GetSearch(nsString& aSearch) const {
    Read(mSearch, aSearch, "WorkerLocation.search");
  }
  void GetHash(nsString& aHash) const { Read(mHash, aHash, "WorkerLocation.hash"); }
  void GetOrigin(nsString& aOrigin) const {
    Read(mOrigin, aOrigin, "WorkerLocation.origin");
  }

 private:
  // Only an http(s) address begins with its origin, unless a user name stands
  // in front of the host.
  uint32_t OriginLength() const {
    uint32_t length = mOrigin.Length();
    return StringBeginsWith(mOrigin, u"http"_ns) &&
                   StringBeginsWith(mHref, mOrigin) &&
                   mHref.Length() > length && mHref.CharAt(length) == '/'
               ? length
               : 0;
  }

  static void Read(const nsString& aStored, nsString& aValue,
                   const char* aSource, uint32_t aOriginLength = 0);
};

}  // namespace mozilla::dom

#endif  // mozilla_dom_location_h_
