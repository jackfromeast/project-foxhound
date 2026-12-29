/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/dom/ReflectionCandidates.h"

#include <algorithm>
#include <bitset>
#include <type_traits>

#include "mozilla/Components.h"
#include "mozilla/StaticPrefs_tainting.h"
#include "mozilla/TextUtils.h"
#include "mozilla/Utf8.h"
#include "mozilla/dom/RemoteType.h"
#include "mozilla/net/NeckoChannelParams.h"
#include "nsIEffectiveTLDService.h"
#include "nsIPrincipal.h"
#include "nsIURI.h"
#include "nsIURIMutator.h"
#include "nsIXULRuntime.h"
#include "nsNetUtil.h"
#include "nsReadableUtils.h"
#include "mozilla/Base64.h"

namespace mozilla::dom {

namespace {

int HexValue(char aChar) {
  if (aChar >= '0' && aChar <= '9') {
    return aChar - '0';
  }
  if (aChar >= 'a' && aChar <= 'f') {
    return aChar - 'a' + 10;
  }
  if (aChar >= 'A' && aChar <= 'F') {
    return aChar - 'A' + 10;
  }
  return -1;
}

// Decodes %XX escapes, and '+' to a space when aPlusIsSpace, with invalid
// UTF-8 replaced by U+FFFD.
void DecodeComponent(const nsACString& aIn, bool aPlusIsSpace,
                     nsCString& aOut) {
  aOut.Truncate();
  const char* p = aIn.BeginReading();
  const char* end = aIn.EndReading();
  while (p < end) {
    char c = *p++;
    if (c == '+' && aPlusIsSpace) {
      aOut.Append(' ');
    } else if (c == '%' && end - p >= 2 && HexValue(p[0]) >= 0 &&
               HexValue(p[1]) >= 0) {
      aOut.Append(char((HexValue(p[0]) << 4) | HexValue(p[1])));
      p += 2;
    } else {
      aOut.Append(c);
    }
  }
  if (!IsUtf8(Span(aOut.BeginReading(), aOut.Length()))) {
    nsAutoString wide;
    CopyUTF8toUTF16(aOut, wide);
    CopyUTF16toUTF8(wide, aOut);
  }
  aOut.Taint().clear();
}

void CutUTF8(nsACString& aString, uint32_t aMax) {
  if (aString.Length() <= aMax) {
    return;
  }
  uint32_t length = aMax;
  while (length > 0 && (uint8_t(aString[length]) & 0xC0) == 0x80) {
    length--;
  }
  aString.Truncate(length);
}

bool IsTokenByte(uint8_t aByte) {
  return IsAsciiAlphanumeric(char(aByte)) || aByte == '-' || aByte == '_';
}

struct Variety {
  uint32_t mDistinct = 0;
  uint32_t mClasses = 0;
  bool mDigit = false;
  bool mLetter = false;
  bool mDashOrUnderscore = false;
};

Variety VarietyOf(const nsACString& aValue) {
  std::bitset<256> seen;
  bool lower = false;
  bool upper = false;
  bool other = false;
  Variety variety;
  for (uint32_t i = 0; i < aValue.Length(); i++) {
    char c = aValue[i];
    uint8_t byte = uint8_t(c);
    seen.set(byte);
    if (IsAsciiLowercaseAlpha(c)) {
      lower = true;
    } else if (IsAsciiUppercaseAlpha(c)) {
      upper = true;
    } else if (IsAsciiDigit(c)) {
      variety.mDigit = true;
    } else {
      other = true;
      variety.mDashOrUnderscore |= c == '-' || c == '_';
    }
  }
  variety.mLetter = lower || upper;
  variety.mDistinct = uint32_t(seen.count());
  variety.mClasses = lower + upper + variety.mDigit + other;
  return variety;
}

bool HasHttpScheme(const nsACString& aValue) {
  return StringBeginsWith(aValue, "http://"_ns,
                          nsCaseInsensitiveCStringComparator) ||
         StringBeginsWith(aValue, "https://"_ns,
                          nsCaseInsensitiveCStringComparator);
}

bool IsOwnOrigin(const nsACString& aValue, nsIURI* aRequest) {
  if (!aRequest || !HasHttpScheme(aValue)) {
    return false;
  }
  nsCOMPtr<nsIURI> uri;
  if (NS_FAILED(NS_NewURI(getter_AddRefs(uri), aValue))) {
    return false;
  }
  nsAutoCString pathQueryRef;
  if (NS_FAILED(uri->GetPathQueryRef(pathQueryRef)) ||
      (!pathQueryRef.IsEmpty() && !pathQueryRef.EqualsLiteral("/"))) {
    return false;
  }
  return ReflectionSameOrigin(uri, aRequest);
}

}  // namespace

uint32_t ReflectionMinLength() {
  return std::clamp(StaticPrefs::tainting_input_reflection_min_length(), 4u,
                    256u);
}

void ParseReflectionQuery(const nsACString& aQuery,
                          nsTArray<std::pair<nsCString, nsCString>>& aOut) {
  for (const nsACString& pair : aQuery.Split('&')) {
    if (pair.IsEmpty()) {
      continue;
    }
    int32_t eq = pair.FindChar('=');
    nsCString key;
    nsCString value;
    if (eq < 0) {
      DecodeComponent(pair, true, key);
    } else {
      DecodeComponent(Substring(pair, 0, eq), true, key);
      DecodeComponent(Substring(pair, eq + 1), true, value);
    }
    aOut.EmplaceBack(std::move(key), std::move(value));
  }
}

bool IsReflectionCandidateValue(const nsACString& aValue, nsIURI* aRequest,
                                uint32_t aMinLength) {
  uint32_t length = aValue.Length();
  if (length < aMinLength || length > kReflectionMaxValueBytes) {
    return false;
  }
  Variety variety = VarietyOf(aValue);
  if (variety.mDistinct < 5) {
    return false;
  }
  if (variety.mClasses < 2 && !(length >= 16 && variety.mDistinct >= 6)) {
    return false;
  }
  return !IsOwnOrigin(aValue, aRequest);
}

namespace {

// The echo test only reads the end of the previous segment.
void KeepTail(nsACString& aSegment) {
  if (aSegment.Length() <= kReflectionMaxPrevSegmentBytes) {
    return;
  }
  uint32_t start = aSegment.Length() - kReflectionMaxPrevSegmentBytes;
  while (start < aSegment.Length() && (uint8_t(aSegment[start]) & 0xC0) == 0x80) {
    start++;
  }
  aSegment.Cut(0, start);
}

// A path segment must also mix letters and digits, which slugs and file names
// such as post-registration or iframe.html do not.
bool IsReflectionPathValue(const nsACString& aValue, nsIURI* aRequest,
                           uint32_t aMinLength) {
  Variety variety = VarietyOf(aValue);
  return variety.mDigit && variety.mLetter &&
         IsReflectionCandidateValue(aValue, aRequest, aMinLength);
}

}  // namespace

uint32_t AppendPathCandidates(nsIURI* aURI, uint32_t aUrlIndex, uint32_t aMax,
                              nsTArray<net::ReflectionCandidate>& aOut) {
  nsAutoCString path;
  if (!aURI || NS_FAILED(aURI->GetFilePath(path)) ||
      !StringBeginsWith(path, "/"_ns)) {
    return 0;
  }
  uint32_t max = std::min(aMax, kReflectionMaxPathCandidatesPerUrl);
  uint32_t minLength = ReflectionMinLength();
  uint32_t added = 0;
  uint32_t leftOut = 0;
  uint32_t index = 0;
  nsAutoCString prevRaw;
  nsAutoCString prevDecoded;
  for (const nsACString& part : Substring(path, 1).Split('/')) {
    nsAutoCString full(part);
    full.Taint().clear();
    nsAutoCString raw(full);
    int32_t params = raw.FindChar(';');
    if (params >= 0) {
      raw.Truncate(params);
    }
    nsAutoCString decoded;
    DecodeComponent(raw, false, decoded);
    const bool isCandidate = !decoded.IsEmpty() &&
                             IsReflectionPathValue(decoded, aURI, minLength);
    if (isCandidate && added == max) {
      leftOut++;
    } else if (isCandidate) {
      nsAutoCString key;
      key.AppendPrintf("path:%u", index);
      nsAutoCString subToken;
      ReflectionSubToken(decoded, subToken);
      aOut.AppendElement(net::ReflectionCandidate(key, false, decoded,
                                                  subToken, aUrlIndex, false,
                                                  true, prevRaw, prevDecoded));
      added++;
    }
    prevRaw = full;
    prevDecoded = decoded;
    KeepTail(prevRaw);
    KeepTail(prevDecoded);
    index++;
  }
  return leftOut;
}

void ReflectionSubToken(const nsACString& aValue, nsACString& aOut) {
  aOut.Truncate();
  bool punctuated = false;
  for (uint32_t i = 0; i < aValue.Length(); i++) {
    punctuated |= !IsTokenByte(uint8_t(aValue[i]));
  }
  if (!punctuated) {
    return;
  }
  uint32_t bestStart = 0;
  uint32_t bestLength = 0;
  uint32_t start = 0;
  uint32_t length = aValue.Length();
  for (uint32_t i = 0; i <= length; i++) {
    if (i < length && IsTokenByte(uint8_t(aValue[i]))) {
      continue;
    }
    if (i - start > bestLength) {
      bestStart = start;
      bestLength = i - start;
    }
    start = i + 1;
  }
  if (bestLength < 16) {
    return;
  }
  const nsDependentCSubstring run(aValue, bestStart, bestLength);
  Variety variety = VarietyOf(run);
  bool mixed = variety.mDigit && variety.mLetter;
  bool longPlain =
      bestLength >= 24 && variety.mDistinct >= 8 && !variety.mDashOrUnderscore;
  if (variety.mDistinct >= 6 && (mixed || longPlain)) {
    aOut.Assign(run);
    aOut.Taint().clear();
  }
}

namespace {

// Foxhound: the string fields of a JSON object, as "name" and value pairs, for
// a parameter that carries JSON, plain or base64. A server that decodes such a
// parameter writes back a field, not the parameter.
void JsonStringFields(const nsACString& aJson,
                      nsTArray<std::pair<nsCString, nsCString>>& aOut) {
  const char* p = aJson.BeginReading();
  const char* end = aJson.EndReading();
  nsCString lastString;
  bool lastWasName = false;
  while (p < end && aOut.Length() < 32) {
    if (*p != '"') {
      if (*p == ':') {
        lastWasName = true;
      } else if (*p == ',' || *p == '{' || *p == '[') {
        lastWasName = false;
      }
      p++;
      continue;
    }
    nsCString str;
    p++;
    while (p < end && *p != '"') {
      if (*p == '\\' && p + 1 < end) {
        p++;
        switch (*p) {
          case 'n': str.Append('\n'); break;
          case 't': str.Append('\t'); break;
          case 'r': str.Append('\r'); break;
          case 'u': {
            if (p + 4 < end) {
              uint32_t cp = 0;
              bool ok = true;
              for (int i = 1; i <= 4; i++) {
                int v = HexValue(p[i]);
                ok &= v >= 0;
                cp = cp * 16 + (v < 0 ? 0 : v);
              }
              if (ok && cp < 0x80) {
                str.Append(char(cp));
                p += 4;
                break;
              }
            }
            str.Append('u');
            break;
          }
          default: str.Append(*p);
        }
      } else {
        str.Append(*p);
      }
      p++;
    }
    p++;
    if (lastWasName) {
      aOut.EmplaceBack(lastString, str);
      lastWasName = false;
    }
    lastString = str;
  }
}

bool LooksLikeJson(const nsACString& aText) {
  for (uint32_t i = 0; i < aText.Length(); i++) {
    char c = aText[i];
    if (c == ' ' || c == '\n' || c == '\t' || c == '\r') {
      continue;
    }
    return c == '{' || c == '[';
  }
  return false;
}

// The JSON a parameter value carries: the value itself, or its base64
// (standard or URL-safe) decoding.
bool NestedJson(const nsACString& aValue, nsACString& aOut) {
  if (LooksLikeJson(aValue)) {
    aOut.Assign(aValue);
    return true;
  }
  if (aValue.Length() < 8) {
    return false;
  }
  nsAutoCString b64;
  for (uint32_t i = 0; i < aValue.Length(); i++) {
    char c = aValue[i];
    if (c == '-') {
      b64.Append('+');
    } else if (c == '_') {
      b64.Append('/');
    } else if (IsAsciiAlphanumeric(c) || c == '+' || c == '/' || c == '=') {
      b64.Append(c);
    } else {
      return false;
    }
  }
  while (b64.Length() % 4) {
    b64.Append('=');
  }
  nsAutoCString decoded;
  if (NS_FAILED(Base64Decode(b64, decoded)) || !LooksLikeJson(decoded)) {
    return false;
  }
  aOut.Assign(decoded);
  return true;
}

}  // namespace

uint32_t AppendQueryCandidates(nsIURI* aURI, uint32_t aUrlIndex,
                               nsTArray<net::ReflectionCandidate>& aOut) {
  nsAutoCString query;
  if (!aURI || NS_FAILED(aURI->GetQuery(query)) || query.IsEmpty()) {
    return 0;
  }
  nsTArray<std::pair<nsCString, nsCString>> pairs;
  ParseReflectionQuery(query, pairs);
  uint32_t minLength = ReflectionMinLength();
  uint32_t added = 0;
  uint32_t examined = std::min<uint32_t>(pairs.Length(),
                                         kReflectionMaxPairsPerUrl);
  uint32_t leftOut = pairs.Length() - examined;
  for (uint32_t i = 0; i < examined; i++) {
    auto& [key, value] = pairs[i];
    const bool isTooLong = value.Length() > kReflectionMaxValueBytes;
    if (key.IsEmpty() ||
        (!isTooLong && !IsReflectionCandidateValue(value, aURI, minLength))) {
      continue;
    }
    bool duplicate = false;
    for (uint32_t j = 0; j < i && !duplicate; j++) {
      duplicate = pairs[j].first == key && pairs[j].second == value;
    }
    if (duplicate) {
      continue;
    }
    if (isTooLong || added == kReflectionMaxCandidatesPerUrl) {
      leftOut++;
      continue;
    }
    bool keyCut = NS_ConvertUTF8toUTF16(key).Length() > kReflectionKeyCut16;
    CutUTF8(key, kReflectionKeyCutBytes);
    nsAutoCString subToken;
    ReflectionSubToken(value, subToken);
    aOut.AppendElement(net::ReflectionCandidate(key, keyCut, value, subToken,
                                                aUrlIndex, false, false,
                                                EmptyCString(),
                                                EmptyCString()));
    added++;
    nsAutoCString json;
    if (!NestedJson(value, json)) {
      continue;
    }
    nsTArray<std::pair<nsCString, nsCString>> fields;
    JsonStringFields(json, fields);
    for (auto& [name, field] : fields) {
      if (!IsReflectionCandidateValue(field, aURI, minLength)) {
        continue;
      }
      if (added == kReflectionMaxCandidatesPerUrl) {
        leftOut++;
        continue;
      }
      nsAutoCString nestedKey(key);
      nestedKey.Append('.');
      nestedKey.Append(name);
      CutUTF8(nestedKey, kReflectionKeyCutBytes);
      nsAutoCString nestedSubToken;
      ReflectionSubToken(field, nestedSubToken);
      aOut.AppendElement(net::ReflectionCandidate(nestedKey, keyCut, field,
                                                  nestedSubToken, aUrlIndex,
                                                  false, false, EmptyCString(),
                                                  EmptyCString()));
      added++;
    }
  }
  return leftOut;
}

namespace {

// The query of an http or https URL or of a path, without the fragment.
bool QueryOfAddress(const nsACString& aValue, nsACString& aOut) {
  if (!StringBeginsWith(aValue, "/"_ns) && !HasHttpScheme(aValue)) {
    return false;
  }
  const int32_t fragment = aValue.FindChar('#');
  const nsDependentCSubstring address(
      aValue, 0, fragment < 0 ? aValue.Length() : uint32_t(fragment));
  const int32_t question = address.FindChar('?');
  if (question < 0) {
    return false;
  }
  aOut.Assign(Substring(address, question + 1));
  return true;
}

}  // namespace

uint32_t AppendAddressCandidates(nsIURI* aURI, uint32_t aUrlIndex,
                                 uint32_t aMax,
                                 nsTArray<net::ReflectionCandidate>& aOut) {
  nsAutoCString query;
  if (!aURI || NS_FAILED(aURI->GetQuery(query)) || query.IsEmpty()) {
    return 0;
  }
  nsTArray<std::pair<nsCString, nsCString>> pairs;
  ParseReflectionQuery(query, pairs);
  const uint32_t minLength = ReflectionMinLength();
  const size_t before = aOut.Length();
  uint32_t leftOut = 0;
  const auto add = [&](const nsACString& aKey, const nsCString& aValue) {
    // The rule of the path, since words such as self-managed are in many texts.
    if (!IsReflectionPathValue(aValue, aURI, minLength)) {
      leftOut += aValue.Length() > kReflectionMaxValueBytes;
      return;
    }
    nsAutoCString key(aKey);
    const bool keyCut =
        NS_ConvertUTF8toUTF16(key).Length() > kReflectionKeyCut16;
    CutUTF8(key, kReflectionKeyCutBytes);
    for (size_t i = before; i < aOut.Length(); i++) {
      if (aOut[i].key() == key && aOut[i].value() == aValue) {
        return;
      }
    }
    if (aOut.Length() - before == aMax) {
      leftOut++;
      return;
    }
    nsAutoCString subToken;
    ReflectionSubToken(aValue, subToken);
    aOut.AppendElement(net::ReflectionCandidate(
        key, keyCut, aValue, subToken, aUrlIndex, false, false, EmptyCString(),
        EmptyCString()));
  };
  pairs.TruncateLength(
      std::min<size_t>(pairs.Length(), kReflectionMaxPairsPerUrl));
  for (const auto& [name, value] : pairs) {
    nsAutoCString inner;
    if (name.IsEmpty() || !QueryOfAddress(value, inner)) {
      continue;
    }
    nsTArray<std::pair<nsCString, nsCString>> fields;
    ParseReflectionQuery(inner, fields);
    const size_t examined =
        std::min<size_t>(fields.Length(), kReflectionMaxPairsPerUrl);
    leftOut += fields.Length() - examined;
    for (size_t i = 0; i < examined; i++) {
      add(name + "."_ns + fields[i].first, fields[i].second);
    }
  }
  return leftOut;
}

namespace {

constexpr nsLiteralCString kPathSeparators[] = {"/"_ns, "\\/"_ns, "%2f"_ns};
// Inline script keeps character references and JS escapes undecoded.
constexpr nsLiteralCString kScriptSeparators[] = {
    "&#x2f;"_ns, "&#47;"_ns, "\\u002f"_ns, "\\x2f"_ns};

char32_t FoldAscii(char32_t aUnit) {
  return aUnit >= 'A' && aUnit <= 'Z' ? aUnit + ('a' - 'A') : aUnit;
}

// Whether the units of aText before aEnd are aSuffix, ignoring ASCII case.
template <typename CharT, typename SuffixT>
bool EndsWithUnits(Span<const CharT> aText, size_t aEnd,
                   Span<const SuffixT> aSuffix) {
  if (aSuffix.IsEmpty() || aSuffix.Length() > aEnd) {
    return false;
  }
  size_t start = aEnd - aSuffix.Length();
  for (size_t i = 0; i < aSuffix.Length(); i++) {
    char32_t text = std::make_unsigned_t<CharT>(aText[start + i]);
    char32_t suffix = std::make_unsigned_t<SuffixT>(aSuffix[i]);
    if (FoldAscii(text) != FoldAscii(suffix)) {
      return false;
    }
  }
  return true;
}

// Whether aText ends at aEnd with the UTF-8 string aSuffix, in the text's
// encoding.
template <typename CharT>
bool EndsWithText(Span<const CharT> aText, size_t aEnd,
                  const nsACString& aSuffix) {
  Span<const char> suffix(aSuffix.BeginReading(), aSuffix.Length());
  if constexpr (std::is_same_v<CharT, char16_t>) {
    if (!IsAscii(suffix)) {
      NS_ConvertUTF8toUTF16 wide(aSuffix);
      return EndsWithUnits(
          aText, aEnd, Span<const char16_t>(wide.BeginReading(), wide.Length()));
    }
  }
  return EndsWithUnits(aText, aEnd, suffix);
}

template <typename CharT>
bool FollowsSeparator(Span<const CharT> aText, size_t aBegin,
                      const net::ReflectionCandidate& aCandidate,
                      const nsLiteralCString& aSeparator) {
  if (!EndsWithText(aText, aBegin, aSeparator)) {
    return false;
  }
  if (aCandidate.prevRaw().IsEmpty()) {
    return true;
  }
  size_t before = aBegin - aSeparator.Length();
  const nsCString& raw = aCandidate.prevRaw();
  int32_t params = raw.FindChar(';');
  return EndsWithText(aText, before, raw) ||
         (params > 0 &&
          EndsWithText(aText, before, Substring(raw, 0, params))) ||
         EndsWithText(aText, before, aCandidate.prevDecoded());
}

template <typename CharT>
bool UrlEcho(Span<const CharT> aText, size_t aBegin,
             const net::ReflectionCandidate& aCandidate, bool aInlineScript) {
  if (!aCandidate.path()) {
    return false;
  }
  for (const nsLiteralCString& separator : kPathSeparators) {
    if (FollowsSeparator(aText, aBegin, aCandidate, separator)) {
      return true;
    }
  }
  if (aInlineScript) {
    for (const nsLiteralCString& separator : kScriptSeparators) {
      if (FollowsSeparator(aText, aBegin, aCandidate, separator)) {
        return true;
      }
    }
  }
  return false;
}

}  // namespace

bool IsReflectionUrlEcho(Span<const char16_t> aText, size_t aBegin,
                         const net::ReflectionCandidate& aCandidate,
                         bool aInlineScript) {
  return UrlEcho(aText, aBegin, aCandidate, aInlineScript);
}

bool IsReflectionUrlEcho(Span<const char> aText, size_t aBegin,
                         const net::ReflectionCandidate& aCandidate,
                         bool aInlineScript) {
  return UrlEcho(aText, aBegin, aCandidate, aInlineScript);
}

void CutReflectionUrl(nsACString& aUrl) { CutUTF8(aUrl, kReflectionUrlCut); }

void ReflectionOriginAndPath(nsIURI* aURI, nsACString& aOut) {
  aOut.Truncate();
  nsCOMPtr<nsIURI> stripped;
  if (NS_FAILED(NS_MutateURI(aURI)
                    .SetUserPass(""_ns)
                    .SetQuery(""_ns)
                    .SetRef(""_ns)
                    .Finalize(stripped)) ||
      NS_FAILED(stripped->GetSpec(aOut))) {
    aOut.Truncate();
  }
  CutReflectionUrl(aOut);
  aOut.Taint().clear();
}

void ReflectionUrlFor(const nsACString& aUrl, nsIPrincipal* aPrincipal,
                      nsACString& aOut) {
  aOut.Truncate();
  nsCOMPtr<nsIURI> uri;
  if (aUrl.IsEmpty() || NS_FAILED(NS_NewURI(getter_AddRefs(uri), aUrl))) {
    return;
  }
  if (aPrincipal && aPrincipal->IsSameOrigin(uri)) {
    aOut.Assign(aUrl);
    CutReflectionUrl(aOut);
    aOut.Taint().clear();
    return;
  }
  ReflectionOriginAndPath(uri, aOut);
}

void KeepReflectionsWithTaint(net::ReflectionLoadData& aData) {
  aData.candidates().RemoveElementsBy(
      [](const net::ReflectionCandidate& aCandidate) {
        return !aCandidate.taint();
      });
  nsTArray<nsCString> urls;
  for (net::ReflectionCandidate& candidate : aData.candidates()) {
    const nsCString& url = aData.urls()[candidate.url()];
    size_t index = urls.IndexOf(url);
    if (index == urls.NoIndex) {
      index = urls.Length();
      urls.AppendElement(url);
    }
    candidate.url() = index;
  }
  aData.urls() = std::move(urls);
}

bool ReflectionSameOrigin(nsIURI* aA, nsIURI* aB) {
  return aA && aB && NS_SecurityCompareURIs(aA, aB, false);
}

bool ReflectionSameOrigin(const nsACString& aA, nsIURI* aB) {
  nsCOMPtr<nsIURI> uri;
  return NS_SUCCEEDED(NS_NewURI(getter_AddRefs(uri), aA)) &&
         ReflectionSameOrigin(uri, aB);
}

void ReflectionSiteKey(nsIURI* aURI, nsACString& aOut) {
  aOut.Truncate();
  if (!aURI) {
    return;
  }
  aURI->GetScheme(aOut);
  aOut.AppendLiteral("://");
  nsAutoCString host;
  nsCOMPtr<nsIEffectiveTLDService> etld = components::EffectiveTLD::Service();
  if (etld && NS_SUCCEEDED(etld->GetBaseDomain(aURI, 0, host)) &&
      !host.IsEmpty()) {
    aOut.Append(host);
    return;
  }
  aURI->GetAsciiHost(host);
  aOut.Append(host);
  aOut.Append(':');
  aOut.AppendInt(NS_GetRealPort(aURI));
}

bool ReflectionProcessCanHold(const nsACString& aRemoteType,
                              nsIPrincipal* aPrincipal,
                              const OriginAttributes& aAttrs) {
  // The parent, and processes that hold no pages of the web.
  if (!StringBeginsWith(aRemoteType, WEB_REMOTE_TYPE)) {
    return true;
  }
  // As IsolationOptionsForNavigation() writes it: "webIsolated=", the site and
  // the attributes, or "web" and the attributes for a process of many sites.
  const int32_t equals = aRemoteType.FindChar('=');
  const nsDependentCSubstring place(
      aRemoteType, equals < 0 ? aRemoteType.Length() : equals + 1);
  const int32_t suffix = place.RFindChar('^');
  OriginAttributes held;
  if (suffix >= 0 && !held.PopulateFromSuffix(Substring(place, suffix))) {
    return false;
  }
  OriginAttributes asked(aAttrs);
  asked.StripAttributes(OriginAttributes::STRIP_FIRST_PARTY_DOMAIN |
                        OriginAttributes::STRIP_PARITION_KEY);
  const nsDependentCSubstring heldSite(place, 0,
                                       suffix < 0 ? place.Length() : suffix);
  if (held != asked) {
    return false;
  }
  // Without site isolation the frames of a cross-origin isolated page are in
  // its process, whatever their site is.
  const bool holdsManySites =
      heldSite.IsEmpty() ||
      (!FissionAutostart() &&
       StringBeginsWith(aRemoteType, WITH_COOP_COEP_REMOTE_TYPE_PREFIX));
  // Any process can hold a page without an origin of its own.
  if (holdsManySites ||
      !(aPrincipal->SchemeIs("https") || aPrincipal->SchemeIs("http"))) {
    return true;
  }
  nsAutoCString site;
  return NS_SUCCEEDED(aPrincipal->GetSiteOriginNoSuffix(site)) &&
         site == heldSite;
}

}  // namespace mozilla::dom
