/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "gtest/gtest.h"

#include "mozilla/BasePrincipal.h"
#include "mozilla/NullPrincipal.h"
#include "mozilla/OriginAttributes.h"
#include "mozilla/dom/ReflectionCandidates.h"
#include "mozilla/dom/ReflectionMatcher.h"
#include "mozilla/dom/ReflectionStore.h"
#include "mozilla/dom/RemoteType.h"
#include "mozilla/net/NeckoChannelParams.h"
#include "nsIURI.h"
#include "nsIXULRuntime.h"
#include "nsNetUtil.h"
#include "nsString.h"

using namespace mozilla;
using namespace mozilla::dom;
using mozilla::net::ReflectionCandidate;

namespace {

nsCOMPtr<nsIURI> Uri(const char* aSpec) {
  nsCOMPtr<nsIURI> uri;
  EXPECT_TRUE(NS_SUCCEEDED(NS_NewURI(getter_AddRefs(uri), aSpec)));
  return uri;
}

bool Qualifies(const char* aValue,
               const char* aRequest = "https://site.example/page") {
  return IsReflectionCandidateValue(nsDependentCString(aValue),
                                    Uri(aRequest).get(), 8);
}

nsTArray<ReflectionCandidate> CandidatesOf(const char* aSpec) {
  nsTArray<ReflectionCandidate> out;
  AppendQueryCandidates(Uri(aSpec).get(), 0, out);
  AppendAddressCandidates(Uri(aSpec).get(), 0, 128, out);
  return out;
}

ReflectionCandidate Candidate(const char* aKey, const char* aValue) {
  nsAutoCString subToken;
  ReflectionSubToken(nsDependentCString(aValue), subToken);
  return ReflectionCandidate(nsCString(aKey), false, nsCString(aValue),
                             subToken, 0, false, false, ""_ns, ""_ns);
}

struct Found {
  nsCString mNeedle;
  uint32_t mBegin;
  uint32_t mEnd;
  bool operator==(const Found& aOther) const {
    return mNeedle == aOther.mNeedle && mBegin == aOther.mBegin &&
           mEnd == aOther.mEnd;
  }
};

nsTArray<Found> Scan16(const nsTArray<ReflectionCandidate>& aCandidates,
                       const char16_t* aText, uint32_t aMinEnd = 0) {
  ReflectionMatcher matcher(aCandidates);
  nsDependentString text(aText);
  nsTArray<ReflectionMatcher::Match> matches;
  matcher.Scan(Span(text.BeginReading(), text.Length()), aMinEnd, matches);
  nsTArray<Found> out;
  for (const auto& match : matches) {
    out.AppendElement(Found{NS_ConvertUTF16toUTF8(Substring(
                                text, match.mBegin, match.mEnd - match.mBegin)),
                            match.mBegin, match.mEnd});
  }
  return out;
}

nsTArray<Found> Scan8(const nsTArray<ReflectionCandidate>& aCandidates,
                      const char* aText) {
  ReflectionMatcher matcher(aCandidates);
  nsDependentCString text(aText);
  nsTArray<ReflectionMatcher::Match> matches;
  matcher.Scan(Span(text.BeginReading(), text.Length()), 0, matches);
  nsTArray<Found> out;
  for (const auto& match : matches) {
    out.AppendElement(Found{
        nsCString(Substring(text, match.mBegin, match.mEnd - match.mBegin)),
        match.mBegin, match.mEnd});
  }
  return out;
}

}  // namespace

TEST(Reflection, RejectsWordsNumbersAndShortValues)
{
  for (const char* value :
       {"", "1", "receive", "callback", "enabled", "12345678", "20261207",
        "aaaaaaa1", "abababab", "en-US", "dashboard", "localhost"}) {
    EXPECT_FALSE(Qualifies(value)) << value;
  }
}

TEST(Reflection, AcceptsCanariesTokensAndUrls)
{
  for (const char* value :
       {"fxcanary1", "fxcanary9", "fxa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5",
        "fxa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5'\"<x>", "https://evil.example/cb",
        "abcdefghijklmnopqrstuvwxyz"}) {
    EXPECT_TRUE(Qualifies(value)) << value;
  }
}

TEST(Reflection, RejectsTheRequestsOwnOrigin)
{
  EXPECT_FALSE(Qualifies("https://site.example/"));
  EXPECT_FALSE(Qualifies("https://site.example:443"));
  EXPECT_FALSE(Qualifies("http://127.0.0.1:4123/", "http://127.0.0.1:4123/x"));
  EXPECT_TRUE(Qualifies("https://site.example/fxcanary1"));
  EXPECT_TRUE(Qualifies("http://127.0.0.1:4124/", "http://127.0.0.1:4123/x"));
}

// A worker gets the values that give taint, and nothing of earlier requests.
TEST(Reflection, KeepsOnlyWhatGivesTaint)
{
  net::ReflectionLoadData data;
  const char* urls[] = {"https://site.example/?a=1", "https://site.example/old",
                        "https://site.example/link", "https://site.example/api"};
  for (const char* url : urls) {
    data.urls().AppendElement(url);
  }
  const auto add = [&data](const char* aValue, uint32_t aUrl, bool aTaint) {
    ReflectionCandidate candidate = Candidate("key", aValue);
    candidate.url() = aUrl;
    candidate.taint() = aTaint;
    data.candidates().AppendElement(candidate);
  };
  add("own-value-1", 0, false);
  add("old-token-2", 1, false);
  add("link-value-3", 2, true);
  add("old-token-4", 3, false);
  add("link-value-5", 2, true);

  KeepReflectionsWithTaint(data);
  ASSERT_EQ(2u, data.candidates().Length());
  EXPECT_TRUE(data.candidates()[0].value().EqualsLiteral("link-value-3"));
  EXPECT_TRUE(data.candidates()[1].value().EqualsLiteral("link-value-5"));
  ASSERT_EQ(1u, data.urls().Length());
  EXPECT_TRUE(data.urls()[0].EqualsLiteral("https://site.example/link"));
  EXPECT_EQ(0u, data.candidates()[0].url());
  EXPECT_EQ(0u, data.candidates()[1].url());

  data.candidates().Clear();
  add("old-token-6", 0, false);
  KeepReflectionsWithTaint(data);
  EXPECT_TRUE(data.candidates().IsEmpty());
  EXPECT_TRUE(data.urls().IsEmpty());
}

TEST(Reflection, SubTokens)
{
  nsAutoCString subToken;
  ReflectionSubToken("fxa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5'\"<x>"_ns, subToken);
  EXPECT_TRUE(subToken.EqualsLiteral("fxa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5"));
  ReflectionSubToken("https://site.example/reset-your-password"_ns, subToken);
  EXPECT_TRUE(subToken.IsEmpty());
  ReflectionSubToken("application/x-www-form-urlencoded"_ns, subToken);
  EXPECT_TRUE(subToken.IsEmpty());
  ReflectionSubToken("fxcanary1"_ns, subToken);
  EXPECT_TRUE(subToken.IsEmpty());
}

TEST(Reflection, ParsesQueries)
{
  nsTArray<ReflectionCandidate> candidates = CandidatesOf(
      "https://site.example/p?a=fxcanary1&a=fxcanary1&b=fxcanary1&c=fx%63anary2"
      "&d=x+y+z+w+v&fxdecoy=1&e=%FFfxcanary3#h=fxcanary4");
  ASSERT_EQ(candidates.Length(), 5u);
  EXPECT_TRUE(candidates[0].key().EqualsLiteral("a"));
  EXPECT_TRUE(candidates[1].key().EqualsLiteral("b"));
  EXPECT_TRUE(candidates[1].value().EqualsLiteral("fxcanary1"));
  EXPECT_TRUE(candidates[2].value().EqualsLiteral("fxcanary2"));
  EXPECT_TRUE(candidates[3].value().EqualsLiteral("x y z w v"));
  EXPECT_TRUE(
      candidates[4].value().Equals("\xEF\xBF\xBD"
                                   "fxcanary3"_ns));
}

TEST(Reflection, ValuesInAnAddress)
{
  const auto keysOf = [](const char* aSpec) {
    nsAutoCString keys;
    for (const ReflectionCandidate& candidate : CandidatesOf(aSpec)) {
      keys.Append(candidate.key() + "="_ns + candidate.value() + " "_ns);
    }
    return keys;
  };
  EXPECT_STREQ(
      "next=/r?q=fxcanary1&n=1&b=true&l=en a=fxcanary2 next.q=fxcanary1 ",
      keysOf("https://site.example/p?next=%2Fr%3Fq%3Dfxcanary1%26n%3D1%26b%3D"
             "true%26l%3Den&a=fxcanary2")
          .get());
  EXPECT_STREQ("next=/r?to=%2Fs%3Fq%3Dfxcanary1 next.to=/s?q=fxcanary1 ",
               keysOf("https://site.example/p?next=%2Fr%3Fto%3D%252Fs%253Fq%253"
                      "Dfxcanary1")
                   .get());
  EXPECT_STREQ("next=/r?q=self-managed ",
               keysOf("https://site.example/p?next=%2Fr%3Fq%3Dself-managed")
                   .get());
  EXPECT_STREQ("next=r?q=fxcanary1 ",
               keysOf("https://site.example/p?next=r%3Fq%3Dfxcanary1").get());
  EXPECT_STREQ("j={\"q\":\"fxcanary1\"} j.q=fxcanary1 ",
               keysOf("https://site.example/p?j=%7B%22q%22%3A%22fxcanary1%22%7D")
                   .get());
}

TEST(Reflection, CutsLongKeys)
{
  nsAutoCString spec("https://site.example/p?");
  for (int i = 0; i < 300; i++) {
    spec.Append('k');
  }
  spec.AppendLiteral("=fxcanary1");
  nsTArray<ReflectionCandidate> candidates = CandidatesOf(spec.get());
  ASSERT_EQ(candidates.Length(), 1u);
  EXPECT_TRUE(candidates[0].keyCut());
  EXPECT_EQ(candidates[0].key().Length(), 300u);
}

TEST(Reflection, LongestMatchFirst)
{
  nsTArray<ReflectionCandidate> candidates;
  candidates.AppendElement(Candidate("a", "fxcanary1"));
  candidates.AppendElement(Candidate("b", "fxcanary10"));
  EXPECT_EQ(Scan16(candidates, u"<p>fxcanary10</p>"),
            nsTArray<Found>({{"fxcanary10"_ns, 3, 13}}));
  EXPECT_EQ(
      Scan16(candidates, u"xfxcanary1y fxcanary10"),
      nsTArray<Found>({{"fxcanary1"_ns, 1, 10}, {"fxcanary10"_ns, 12, 22}}));
}

TEST(Reflection, ValueBeatsItsSubToken)
{
  nsTArray<ReflectionCandidate> candidates;
  candidates.AppendElement(
      Candidate("q", "fxa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5'\"<x>"));
  EXPECT_EQ(
      Scan16(candidates, u"[fxa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5'\"<x>]"),
      nsTArray<Found>({{"fxa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5'\"<x>"_ns, 1, 38}}));
  EXPECT_EQ(Scan16(candidates, u"\"fxa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5\\u0027\""),
            nsTArray<Found>({{"fxa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5"_ns, 1, 33}}));
}

TEST(Reflection, ValueWithTaintWithinOneWithout)
{
  for (const bool outer : {false, true}) {
    for (const bool inner : {false, true}) {
      nsTArray<ReflectionCandidate> candidates;
      candidates.AppendElement(Candidate("next", "/list?q=fxcanary1"));
      candidates.AppendElement(Candidate("q", "fxcanary1"));
      candidates[0].taint() = outer;
      candidates[1].taint() = inner;
      nsTArray<Found> found = Scan16(candidates, u"to /list?q=fxcanary1.");
      ASSERT_EQ(found.Length(), inner && !outer ? 2u : 1u);
      EXPECT_EQ(found[0], (Found{"/list?q=fxcanary1"_ns, 3, 20}));
      EXPECT_EQ(found.LastElement().mEnd, 20u);
    }
  }
}

TEST(Reflection, NeverMatchesAPrefix)
{
  nsTArray<ReflectionCandidate> candidates;
  candidates.AppendElement(Candidate("id", "fxcanary1"));
  candidates.AppendElement(Candidate("q", "fxcanary2"));
  candidates.AppendElement(Candidate("r", "fxcanary3"));
  EXPECT_EQ(Scan16(candidates, u"Try another fxcanary search. fxcanary3"),
            nsTArray<Found>({{"fxcanary3"_ns, 29, 38}}));
}

TEST(Reflection, Utf8AndUtf16Agree)
{
  nsTArray<ReflectionCandidate> candidates;
  candidates.AppendElement(Candidate("q", "fx\xC3\xA9tag12345"));
  EXPECT_EQ(Scan8(candidates, "a \xE2\x82\xAC fx\xC3\xA9tag12345;"),
            nsTArray<Found>({{"fx\xC3\xA9tag12345"_ns, 6, 18}}));
  EXPECT_EQ(Scan16(candidates, u"a € fxétag12345;"),
            nsTArray<Found>({{"fx\xC3\xA9tag12345"_ns, 4, 15}}));
}

TEST(Reflection, OverlapScanFindsASplitCanaryOnce)
{
  nsTArray<ReflectionCandidate> candidates;
  candidates.AppendElement(Candidate("q", "fxcanary1"));
  // The second chunk is "ary1 fxcanary1", scanned with the 8 units before it.
  EXPECT_EQ(Scan16(candidates, u"x fxcanary1 fxcanary1", 13),
            nsTArray<Found>({{"fxcanary1"_ns, 12, 21}}));
  EXPECT_EQ(Scan16(candidates, u"p fxcanary1", 5),
            nsTArray<Found>({{"fxcanary1"_ns, 2, 11}}));
}

TEST(Reflection, SiteKeys)
{
  nsAutoCString site;
  ReflectionSiteKey(Uri("https://auth.example.com/x").get(), site);
  EXPECT_TRUE(site.EqualsLiteral("https://example.com"));
  // Someone in the network can write the page of the other scheme.
  ReflectionSiteKey(Uri("http://auth.example.com/x").get(), site);
  EXPECT_TRUE(site.EqualsLiteral("http://example.com"));
  ReflectionSiteKey(Uri("http://127.0.0.1:4123/x").get(), site);
  EXPECT_TRUE(site.EqualsLiteral("http://127.0.0.1:4123"));
  ReflectionSiteKey(Uri("http://localhost/x").get(), site);
  EXPECT_TRUE(site.EqualsLiteral("http://localhost:80"));
}

TEST(Reflection, ProcessOfWhoAsks)
{
  const auto canHold = [](const char* aRemoteType, const char* aUrl,
                          uint32_t aContainer = 0, uint32_t aPrivate = 0) {
    OriginAttributes attrs;
    attrs.mUserContextId = aContainer;
    attrs.mPrivateBrowsingId = aPrivate;
    // Those of a channel have the top page too, which no process is named by.
    attrs.mPartitionKey = u"(https,top.example)"_ns;
    nsCOMPtr<nsIPrincipal> principal =
        BasePrincipal::CreateContentPrincipal(Uri(aUrl).get(), attrs);
    return ReflectionProcessCanHold(nsDependentCString(aRemoteType), principal,
                                    attrs);
  };
  for (const char* kind : {"webIsolated", "webCOOP+COEP", "webServiceWorker"}) {
    const nsCString site = nsCString(kind) + "=https://example.com"_ns;
    EXPECT_TRUE(canHold(site.get(), "https://auth.example.com/x"));
    EXPECT_TRUE(canHold(site.get(), "https://example.com:8443/x"));
    // Such a process has the frames of others too when sites are not isolated.
    const bool holdsOthers =
        !FissionAutostart() && !strcmp(kind, "webCOOP+COEP");
    EXPECT_EQ(canHold(site.get(), "http://example.com/x"), holdsOthers);
    EXPECT_EQ(canHold(site.get(), "https://other.example/x"), holdsOthers);
    EXPECT_FALSE(canHold(site.get(), "https://example.com/x", 1));
    EXPECT_FALSE(canHold(site.get(), "https://example.com/x", 0, 1));
    const nsCString container = site + "^userContextId=1&disableJit=1"_ns;
    EXPECT_TRUE(canHold(container.get(), "https://example.com/x", 1));
    EXPECT_FALSE(canHold(container.get(), "https://example.com/x"));
    EXPECT_FALSE(canHold(container.get(), "https://example.com/x", 2));
    const nsCString hidden = site + "^privateBrowsingId=1"_ns;
    EXPECT_TRUE(canHold(hidden.get(), "https://example.com/x", 0, 1));
    EXPECT_FALSE(canHold(hidden.get(), "https://example.com/x"));
  }
  EXPECT_TRUE(canHold("webIsolated=http://localhost", "http://localhost:81/x"));
  EXPECT_TRUE(canHold("webIsolated=http://127.0.0.1", "http://127.0.0.1:81/x"));
  // A process of many sites.
  EXPECT_TRUE(canHold("web", "https://example.com/x"));
  EXPECT_TRUE(canHold("web=^disableJit=1", "https://example.com/x"));
  EXPECT_TRUE(canHold("web=^userContextId=1", "https://example.com/x", 1));
  EXPECT_FALSE(canHold("web", "https://example.com/x", 1));
  EXPECT_FALSE(canHold("web=^userContextId=1", "https://example.com/x"));
  // A sandboxed page or a data: worker has no site.
  nsCOMPtr<nsIPrincipal> noSite =
      NullPrincipal::CreateWithoutOriginAttributes();
  EXPECT_TRUE(ReflectionProcessCanHold("webIsolated=https://example.com"_ns,
                                       noSite, {}));
  // Other kinds name neither.
  EXPECT_TRUE(canHold("privilegedmozilla", "https://example.com/x", 0, 1));
  EXPECT_TRUE(ReflectionProcessCanHold(NOT_REMOTE_TYPE, nullptr, {}));
}

TEST(Reflection, OriginAndPath)
{
  nsAutoCString url;
  ReflectionOriginAndPath(
      Uri("https://u:p@site.example/a/b?code=secret#f").get(), url);
  EXPECT_TRUE(url.EqualsLiteral("https://site.example/a/b"));
}

TEST(Reflection, StoreSeparatesContextsAndSites)
{
  RefPtr<ReflectionStore> store = ReflectionStore::GetOrCreate();
  ASSERT_TRUE(store);
  store->ClearAll();
  OriginAttributes first;
  first.mUserContextId = 41;
  OriginAttributes second;
  second.mUserContextId = 42;
  nsTArray<ReflectionCandidate> candidates;
  candidates.AppendElement(Candidate("note", "fxstored01"));
  store->Add(first, "127.0.0.1:4000"_ns, candidates,
             "http://127.0.0.1:4000/store?note=fxstored01"_ns);

  auto stored = [&](const OriginAttributes& aAttrs, const char* aSite,
                    const nsTArray<nsCString>& aSkip) {
    nsTArray<nsCString> urls;
    nsTArray<ReflectionCandidate> out;
    store->AppendStored(aAttrs, nsDependentCString(aSite), aSkip, 32, urls,
                        out);
    return out.Length();
  };
  EXPECT_EQ(stored(first, "127.0.0.1:4000", {}), 1u);
  EXPECT_EQ(stored(second, "127.0.0.1:4000", {}), 0u);
  EXPECT_EQ(stored(first, "127.0.0.1:4001", {}), 0u);
  EXPECT_EQ(stored(first, "127.0.0.1:4000", {"fxstored01"_ns}), 0u);

  store->AddNavigationValues(first, {"fxnavigat1"_ns});
  EXPECT_TRUE(store->WasNavigated(first, "fxnavigat1"_ns));
  EXPECT_FALSE(store->WasNavigated(second, "fxnavigat1"_ns));

  store->Observe(nullptr, "clear-origin-attributes-data",
                 u"{\"userContextId\":41}");
  EXPECT_EQ(stored(first, "127.0.0.1:4000", {}), 0u);
  EXPECT_FALSE(store->WasNavigated(first, "fxnavigat1"_ns));
}

TEST(Reflection, StoreBoundsABucket)
{
  RefPtr<ReflectionStore> store = ReflectionStore::GetOrCreate();
  ASSERT_TRUE(store);
  store->ClearAll();
  OriginAttributes attrs;
  const uint32_t count = ReflectionStore::kMaxEntriesPerBucket + 100;
  for (uint32_t i = 0; i < count; i++) {
    nsAutoCString value("fxbound");
    value.AppendInt(10000 + i);
    nsTArray<ReflectionCandidate> candidates;
    candidates.AppendElement(Candidate("k", value.get()));
    store->Add(attrs, "example.com"_ns, candidates,
               "https://example.com/"_ns);
  }
  nsTArray<nsCString> urls;
  nsTArray<ReflectionCandidate> out;
  store->AppendStored(attrs, "example.com"_ns, {}, 1000, urls, out);
  EXPECT_EQ(out.Length(), ReflectionStore::kMaxEntriesPerBucket);
  nsAutoCString last("fxbound");
  last.AppendInt(10000 + count - 1);
  EXPECT_TRUE(out[0].value().Equals(last));
  EXPECT_EQ(urls.Length(), 1u);
  store->ClearAll();
}

TEST(Reflection, PathCandidates)
{
  nsTArray<ReflectionCandidate> out;
  AppendPathCandidates(
      Uri("https://site.example/a;jsessionid=AbC123xyZ9/post-registration/"
          "item12345abc/%E5%95%86%E5%93%81/x9y8z7w6v5;v=2/")
          .get(),
      3, 16, out);
  ASSERT_EQ(out.Length(), 2u);
  EXPECT_TRUE(out[0].key().EqualsLiteral("path:2"));
  EXPECT_TRUE(out[0].value().EqualsLiteral("item12345abc"));
  EXPECT_TRUE(out[0].path());
  EXPECT_EQ(out[0].url(), 3u);
  EXPECT_TRUE(out[0].prevRaw().EqualsLiteral("post-registration"));
  EXPECT_TRUE(out[1].key().EqualsLiteral("path:4"));
  EXPECT_TRUE(out[1].value().EqualsLiteral("x9y8z7w6v5"));
  EXPECT_TRUE(out[1].prevRaw().EqualsLiteral("%E5%95%86%E5%93%81"));
  EXPECT_TRUE(out[1].prevDecoded().Equals("\xE5\x95\x86\xE5\x93\x81"_ns));

  out.Clear();
  AppendPathCandidates(Uri("https://site.example/a//item12345abc").get(), 0,
                       16, out);
  ASSERT_EQ(out.Length(), 1u);
  EXPECT_TRUE(out[0].key().EqualsLiteral("path:2"));
  EXPECT_TRUE(out[0].prevRaw().IsEmpty());
}

TEST(Reflection, PathCandidatesAreBounded)
{
  nsAutoCString spec("https://site.example");
  for (int i = 0; i < 20; i++) {
    spec.AppendPrintf("/s%04dabcd", i);
  }
  nsTArray<ReflectionCandidate> out;
  AppendPathCandidates(Uri(spec.get()).get(), 0, 32, out);
  ASSERT_EQ(out.Length(), kReflectionMaxPathCandidatesPerUrl);
  EXPECT_TRUE(out[15].key().EqualsLiteral("path:15"));
  out.Clear();
  AppendPathCandidates(Uri(spec.get()).get(), 0, 3, out);
  EXPECT_EQ(out.Length(), 3u);

  nsAutoCString longPrev("https://site.example/");
  for (int i = 0; i < 200; i++) {
    longPrev.Append('a');
  }
  longPrev.AppendLiteral("/item12345abc");
  out.Clear();
  AppendPathCandidates(Uri(longPrev.get()).get(), 0, 16, out);
  ASSERT_EQ(out.Length(), 1u);
  EXPECT_EQ(out[0].prevRaw().Length(), kReflectionMaxPrevSegmentBytes);
  EXPECT_EQ(out[0].prevDecoded().Length(), kReflectionMaxPrevSegmentBytes);
}

namespace {

ReflectionCandidate PathCandidate(const char* aValue, const char* aPrevRaw,
                                  const char* aPrevDecoded) {
  return ReflectionCandidate("path:1"_ns, false, nsCString(aValue), ""_ns, 0,
                             false, true, nsCString(aPrevRaw),
                             nsCString(aPrevDecoded));
}

bool Echo16(const ReflectionCandidate& aCandidate, const char16_t* aText,
            bool aInlineScript = false) {
  nsDependentString text(aText);
  int32_t begin = text.Find(NS_ConvertUTF8toUTF16(aCandidate.value()));
  EXPECT_GE(begin, 0);
  return IsReflectionUrlEcho(Span(text.BeginReading(), text.Length()),
                             size_t(begin), aCandidate, aInlineScript);
}

bool Echo8(const ReflectionCandidate& aCandidate, const char* aText) {
  nsDependentCString text(aText);
  int32_t begin = text.Find(aCandidate.value());
  EXPECT_GE(begin, 0);
  return IsReflectionUrlEcho(Span(text.BeginReading(), text.Length()),
                             size_t(begin), aCandidate, false);
}

}  // namespace

TEST(Reflection, UrlEchoes)
{
  ReflectionCandidate shop = PathCandidate("abc12345xyz", "shop", "shop");
  EXPECT_TRUE(Echo16(shop, u"https://h.example/shop/abc12345xyz"));
  EXPECT_TRUE(Echo16(shop, u"<a href=\"/SHOP/abc12345xyz\">"));
  EXPECT_TRUE(Echo16(shop, u"\\/shop\\/abc12345xyz"));
  EXPECT_TRUE(Echo16(shop, u"%2Fshop%2fabc12345xyz"));
  EXPECT_TRUE(Echo8(shop, "Location: /shop/abc12345xyz"));
  EXPECT_FALSE(Echo16(shop, u"abc12345xyz"));
  EXPECT_FALSE(Echo16(shop, u"/abc12345xyz"));
  EXPECT_FALSE(Echo16(shop, u"shop abc12345xyz"));
  EXPECT_FALSE(Echo16(shop, u"/other/abc12345xyz"));

  for (const char16_t* text :
       {u"\"\\u002Fshop\\u002Fabc12345xyz\"", u"'\\x2fshop\\x2Fabc12345xyz'",
        u"&#x2F;shop&#47;abc12345xyz"}) {
    EXPECT_TRUE(Echo16(shop, text, true));
    EXPECT_FALSE(Echo16(shop, text, false));
  }

  ReflectionCandidate wide = PathCandidate(
      "item12345", "%E5%95%86%E5%93%81", "\xE5\x95\x86\xE5\x93\x81");
  EXPECT_TRUE(Echo16(wide, u"/商品/item12345"));
  EXPECT_TRUE(Echo16(wide, u"/%e5%95%86%e5%93%81/item12345"));
  EXPECT_TRUE(Echo8(wide, "/\xE5\x95\x86\xE5\x93\x81/item12345"));
  EXPECT_FALSE(Echo16(wide, u"/商/item12345"));

  ReflectionCandidate params = PathCandidate("abc12345xyz", "a;v=2", "a");
  EXPECT_TRUE(Echo16(params, u"/a;v=2/abc12345xyz"));
  EXPECT_TRUE(Echo16(params, u"/a/abc12345xyz"));
  ReflectionCandidate shoes =
      PathCandidate("abc12345xyz", "red%20shoes;v=2", "red shoes");
  EXPECT_TRUE(Echo16(shoes, u"/red%20shoes;v=2/abc12345xyz"));
  EXPECT_TRUE(Echo16(shoes, u"/red%20shoes/abc12345xyz"));
  EXPECT_TRUE(Echo16(shoes, u"/red shoes/abc12345xyz"));

  ReflectionCandidate first = PathCandidate("abc12345xyz", "", "");
  EXPECT_TRUE(Echo16(first, u"https://h.example/abc12345xyz"));
  EXPECT_FALSE(Echo16(first, u" abc12345xyz"));

  ReflectionCandidate query = Candidate("q", "abc12345xyz");
  EXPECT_FALSE(Echo16(query, u"/shop/abc12345xyz"));
}
