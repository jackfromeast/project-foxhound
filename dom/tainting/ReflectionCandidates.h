/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: which request parameters Wave 4 looks for in responses. See
 * "Candidates" in taint/docs/InputReports.md.
 */

#ifndef mozilla_dom_ReflectionCandidates_h
#define mozilla_dom_ReflectionCandidates_h

#include <utility>

#include "mozilla/OriginAttributes.h"
#include "mozilla/Span.h"
#include "nsString.h"
#include "nsTArray.h"

class nsIURI;
class nsIPrincipal;

namespace mozilla {

namespace net {
class ReflectionCandidate;
class ReflectionLoadData;
}  // namespace net

namespace dom {

inline constexpr uint32_t kReflectionMaxValueBytes = 512;
inline constexpr uint32_t kReflectionMaxCandidatesPerUrl = 128;
inline constexpr uint32_t kReflectionMaxPairsPerUrl = 256;
inline constexpr uint32_t kReflectionUrlCut = 2048;
inline constexpr uint32_t kReflectionKeyCut16 = 256;
inline constexpr uint32_t kReflectionKeyCutBytes = 768;
inline constexpr uint32_t kReflectionMaxPathCandidatesPerUrl = 16;
// The bytes of the previous segment a path candidate keeps for its echo test.
inline constexpr uint32_t kReflectionMaxPrevSegmentBytes = 64;

// The current min_length pref, clamped.
uint32_t ReflectionMinLength();

// Splits an application/x-www-form-urlencoded query into decoded pairs, with
// invalid UTF-8 replaced by U+FFFD.
void ParseReflectionQuery(const nsACString& aQuery,
                          nsTArray<std::pair<nsCString, nsCString>>& aOut);

// Whether a decoded parameter value of a request to aRequest is a candidate.
bool IsReflectionCandidateValue(const nsACString& aValue, nsIURI* aRequest,
                                uint32_t aMinLength);

// The token inside a value with punctuation that is looked for on its own, or
// an empty string.
void ReflectionSubToken(const nsACString& aValue, nsACString& aOut);

// Appends the candidates of aURI's query, at most
// kReflectionMaxCandidatesPerUrl, each pointing at URL index aUrlIndex. Returns
// how many it left out.
uint32_t AppendQueryCandidates(nsIURI* aURI, uint32_t aUrlIndex,
                               nsTArray<net::ReflectionCandidate>& aOut);

// Appends the values in the addresses that parameters of aURI carry, such as the
// one to go back to, at most aMax, each pointing at URL index aUrlIndex. The key
// of `q` in the address of `next` is "next.q". Returns how many it left out.
uint32_t AppendAddressCandidates(nsIURI* aURI, uint32_t aUrlIndex,
                                 uint32_t aMax,
                                 nsTArray<net::ReflectionCandidate>& aOut);

// Appends the candidates of aURI's path segments, at most aMax and
// kReflectionMaxPathCandidatesPerUrl, each pointing at URL index aUrlIndex.
// Returns how many it left out.
uint32_t AppendPathCandidates(nsIURI* aURI, uint32_t aUrlIndex, uint32_t aMax,
                              nsTArray<net::ReflectionCandidate>& aOut);

// Whether a match of aCandidate that starts at aBegin in aText continues a
// copy of the request URL rather than reflecting a value: it follows a path
// separator, which for a candidate with a non-empty previous segment follows
// that segment, ignoring ASCII case. aInlineScript also accepts the character
// references and JS escapes of '/', which script text keeps undecoded.
bool IsReflectionUrlEcho(Span<const char16_t> aText, size_t aBegin,
                         const net::ReflectionCandidate& aCandidate,
                         bool aInlineScript);
bool IsReflectionUrlEcho(Span<const char> aText, size_t aBegin,
                         const net::ReflectionCandidate& aCandidate,
                         bool aInlineScript);

// Cuts aUrl to kReflectionUrlCut bytes without splitting a UTF-8 sequence.
void CutReflectionUrl(nsACString& aUrl);

// aURI's spec without user, password, query and fragment.
void ReflectionOriginAndPath(nsIURI* aURI, nsACString& aOut);

// aUrl unchanged when it is same-origin with aPrincipal, else its origin and
// path, cut to kReflectionUrlCut.
void ReflectionUrlFor(const nsACString& aUrl, nsIPrincipal* aPrincipal,
                      nsACString& aOut);

// Whether two URLs have the same scheme, host and port.
bool ReflectionSameOrigin(nsIURI* aA, nsIURI* aB);
bool ReflectionSameOrigin(const nsACString& aA, nsIURI* aB);

// The scheme and the eTLD+1 of aURI, or host:port in place of that for IP
// literals and hosts without a public suffix. Pages of one key can share a
// process. So can those of two ports of one such host, whose keys differ.
void ReflectionSiteKey(nsIURI* aURI, nsACString& aOut);

// Whether a process of the kind aRemoteType can hold a page of aPrincipal in
// the container and the private or normal window of aAttrs. A process tells for
// whom it asks, and only its kind is known without it. The kind names no site
// when many share the process.
bool ReflectionProcessCanHold(const nsACString& aRemoteType,
                              nsIPrincipal* aPrincipal,
                              const OriginAttributes& aAttrs);

// Leaves of the inputs that a response is searched for only those that give
// taint, and their URLs. A worker makes no records, so all others, such as the
// values of earlier requests to the site, are of no use to it and stay in the
// parent.
void KeepReflectionsWithTaint(net::ReflectionLoadData& aData);

}  // namespace dom
}  // namespace mozilla

#endif  // mozilla_dom_ReflectionCandidates_h
