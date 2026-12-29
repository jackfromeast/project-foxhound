/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/dom/InputReflection.h"

#include <algorithm>
#include <type_traits>

#include "mozilla/BasePrincipal.h"
#include "mozilla/StaticPrefs_tainting.h"
#include "mozilla/dom/CharacterDataBuffer.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/InputReport.h"
#include "mozilla/dom/ReflectionCandidates.h"
#include "mozilla/dom/ReflectionData.h"
#include "mozilla/dom/Text.h"
#include "nsGkAtoms.h"
#include "nsGlobalWindowInner.h"
#include "nsIPrincipal.h"
#include "nsTaintingUtils.h"

namespace mozilla::dom {

namespace {

// The window aDoc records into now, or null when it has none that may
// receive records.
nsGlobalWindowInner* ReceivingWindow(Document* aDoc) {
  if (!aDoc || aDoc->IsLoadedAsData()) {
    return nullptr;
  }
  nsIPrincipal* principal = aDoc->NodePrincipal();
  if (!principal || principal->IsSystemPrincipal() ||
      principal->GetIsExpandedPrincipal()) {
    return nullptr;
  }
  nsGlobalWindowInner* window =
      nsGlobalWindowInner::Cast(aDoc->GetInnerWindow());
  if (!window || window->IsDying() || !window->IsCurrentInnerWindow() ||
      window->GetExtantDoc() != aDoc) {
    return nullptr;
  }
  return window;
}

void RecordNow(Document* aDoc, const ReflectionRecord& aRecord,
               uint32_t aCount) {
  nsGlobalWindowInner* window = ReceivingWindow(aDoc);
  if (!window) {
    return;
  }
  ReflectionRecord record(aRecord);
  ReflectionUrlFor(aRecord.mInputUrl, aDoc->NodePrincipal(), record.mInputUrl);
  AddReflectionRecord(window, record, aCount);
}

void CountDrops(Document* aDoc, const ReflectionDrops& aDrops) {
  if (aDrops.IsEmpty()) {
    return;
  }
  if (aDoc->ReflectionRecordsReleased()) {
    AddReflectionDrops(ReceivingWindow(aDoc), aDrops);
  } else {
    aDoc->EnsureReflectionState().DeferDrops(aDrops);
  }
}

bool ReflectionTaintActive() {
  return StaticPrefs::tainting_active() &&
         StaticPrefs::tainting_source_server_reflection();
}

bool SameRecord(const ReflectionRecord& aA, const ReflectionRecord& aB) {
  return aA.mWhere == aB.mWhere && aA.mKey == aB.mKey &&
         aA.mCanary == aB.mCanary && aA.mInputUrl == aB.mInputUrl &&
         aA.mUrlEcho == aB.mUrlEcho;
}

}  // namespace

void RecordReflection(Document* aDoc, const ReflectionRecord& aRecord) {
  if (!aDoc || !InputReflectionsEnabled()) {
    return;
  }
  if (!aDoc->ReflectionRecordsReleased()) {
    aDoc->EnsureReflectionState().Defer(aRecord);
    return;
  }
  RecordNow(aDoc, aRecord, 1);
}

void RecordPendingReflections(Document* aDoc, const ReflectionData* aData,
                              bool aWithSetCookie) {
  if (!aData) {
    return;
  }
  CountDrops(aDoc, {aData->Data().droppedPending(),
                    aData->Data().droppedCandidates()});
  for (const net::PendingReflection& pending : aData->Data().pending()) {
    if (!aWithSetCookie && pending.where() == ReflectionWhere::SetCookie) {
      continue;
    }
    ReflectionRecord record;
    record.mKey = pending.key();
    record.mKeyCut = pending.keyCut();
    record.mCanary = pending.canary();
    record.mWhere = pending.where();
    record.mInputUrl = aData->Url(pending.url());
    record.mUrlEcho = pending.urlEcho();
    RecordReflection(aDoc, record);
  }
}

void ScanNetworkText(Document* aDoc, Text* aNode, uint32_t aOldLength,
                     bool aHadUnreportedTaint) {
  DocumentReflectionState* state = aDoc ? aDoc->GetReflectionState() : nullptr;
  if (!state) {
    return;
  }
  nsIContent* parent = aNode->GetParent();
  if (parent && (parent->IsHTMLElement(nsGkAtoms::style) ||
                 parent->IsSVGElement(nsGkAtoms::style))) {
    return;
  }
  bool script = parent && (parent->IsHTMLElement(nsGkAtoms::script) ||
                           parent->IsSVGElement(nsGkAtoms::script));
  state->ScanText(
      aDoc, aNode, aOldLength,
      script ? ReflectionWhere::InlineScript : ReflectionWhere::Text);
  // An append clears the node's reported mark. Reflected script text must
  // not report again when script moves the element.
  if (script && !aHadUnreportedTaint &&
      aNode->GetCharacterDataBuffer()->isTainted()) {
    MarkTaintReported(*aNode);
  }
}

bool ScanNetworkValue(Document* aDoc, nsAString& aValue,
                      ReflectionWhere aWhere) {
  DocumentReflectionState* state = aDoc ? aDoc->GetReflectionState() : nullptr;
  return state && state->ScanValue(aDoc, aValue, aWhere);
}

ReflectionScanner::ReflectionScanner(ReflectionData* aData) : mData(aData) {}

ReflectionScanner::~ReflectionScanner() = default;

bool ReflectionScanner::HasCandidates() const {
  return mData && mData->HasCandidates();
}

const ReflectionMatcher& ReflectionScanner::Matcher() {
  if (!mMatcher) {
    mMatcher = MakeUnique<ReflectionMatcher>(mData->Data().candidates());
  }
  return *mMatcher;
}

uint32_t ReflectionScanner::MaxLength16() {
  return HasCandidates() ? Matcher().MaxLength16() : 0;
}

uint32_t ReflectionScanner::EchoContext16() {
  if (!HasCandidates()) {
    return 0;
  }
  uint32_t context = 0;
  for (const net::ReflectionCandidate& candidate :
       mData->Data().candidates()) {
    if (candidate.path()) {
      // The longest separator, "&#x2F;", is 6 units.
      context = std::max<uint32_t>(
          context, 6 + std::max(candidate.prevRaw().Length(),
                                candidate.prevDecoded().Length()));
    }
  }
  return context;
}

template <typename CharT>
void ReflectionScanner::RecordMatch(Document* aDoc, Span<const CharT> aText,
                                    const ReflectionMatcher::Match& aMatch,
                                    ReflectionWhere aWhere) {
  nsAutoCString canary;
  Span<const CharT> found =
      aText.Subspan(aMatch.mBegin, aMatch.mEnd - aMatch.mBegin);
  if constexpr (std::is_same_v<CharT, char16_t>) {
    CopyUTF16toUTF8(nsDependentSubstring(found.Elements(), found.Length()),
                    canary);
  } else {
    canary.Assign(found.Elements(), found.Length());
  }
  canary.Taint().clear();
  bool urlEcho = UrlEcho(aText, aMatch, aWhere);
  for (const ReflectionMatcher::Owner& owner :
       Matcher().Owners(aMatch.mNeedle)) {
    const net::ReflectionCandidate& candidate =
        mData->Data().candidates()[owner.mCandidate];
    ReflectionRecord record;
    record.mKey = candidate.key();
    record.mKeyCut = candidate.keyCut();
    record.mCanary = canary;
    record.mWhere = aWhere;
    record.mInputUrl = mData->Url(candidate.url());
    record.mUrlEcho = candidate.path() && urlEcho;
    record.mTainted = candidate.taint() && !record.mUrlEcho;
    RecordReflection(aDoc, record);
  }
}

template <typename CharT>
bool ReflectionScanner::UrlEcho(Span<const CharT> aText,
                                const ReflectionMatcher::Match& aMatch,
                                ReflectionWhere aWhere) {
  for (const ReflectionMatcher::Owner& owner :
       Matcher().Owners(aMatch.mNeedle)) {
    if (IsReflectionUrlEcho(aText, aMatch.mBegin,
                            mData->Data().candidates()[owner.mCandidate],
                            aWhere == ReflectionWhere::InlineScript)) {
      return true;
    }
  }
  return false;
}

template <typename CharT>
void ReflectionScanner::ScanImpl(Document* aDoc, Span<const CharT> aText,
                                 uint32_t aMinEnd, ReflectionWhere aWhere,
                                 nsTArray<ReflectionMatcher::Match>* aMatches,
                                 uint32_t aMinBegin) {
  if (!HasCandidates() || aText.IsEmpty()) {
    return;
  }
  nsTArray<ReflectionMatcher::Match> matches;
  if constexpr (std::is_same_v<CharT, char16_t>) {
    Matcher().Scan(aText, aMinEnd, matches, aMinBegin);
  } else {
    MOZ_ASSERT(aMinBegin == 0);
    Matcher().Scan(aText, aMinEnd, matches);
  }
  for (const ReflectionMatcher::Match& match : matches) {
    RecordMatch(aDoc, aText, match, aWhere);
  }
  if (aMatches) {
    aMatches->AppendElements(matches);
  }
}

void ReflectionScanner::Scan(Document* aDoc, Span<const char16_t> aText,
                             uint32_t aMinEnd, ReflectionWhere aWhere,
                             nsTArray<ReflectionMatcher::Match>* aMatches,
                             uint32_t aMinBegin) {
  ScanImpl(aDoc, aText, aMinEnd, aWhere, aMatches, aMinBegin);
}

void ReflectionScanner::Scan(Document* aDoc, Span<const char> aText,
                             uint32_t aMinEnd, ReflectionWhere aWhere,
                             nsTArray<ReflectionMatcher::Match>* aMatches) {
  ScanImpl(aDoc, aText, aMinEnd, aWhere, aMatches, 0);
}

TaintFlow ReflectionScanner::FlowFor(Document* aDoc, uint32_t aCandidate,
                                     ReflectionWhere aWhere) {
  uint32_t key = aCandidate << 8 | uint8_t(aWhere);
  for (const auto& [flowKey, flow] : mFlows) {
    if (flowKey == key) {
      return flow;
    }
  }
  const net::ReflectionCandidate& candidate =
      mData->Data().candidates()[aCandidate];
  nsAutoCString url;
  ReflectionUrlFor(mData->Url(candidate.url()),
                   aDoc ? aDoc->NodePrincipal() : nullptr, url);
  NS_ConvertUTF8toUTF16 key16(candidate.key());
  NS_ConvertASCIItoUTF16 where16(ReflectionWhereName(aWhere));
  NS_ConvertUTF8toUTF16 url16(url);
  TaintOperation op(
      "server.reflection",
      {std::u16string(key16.BeginReading(), key16.Length()),
       std::u16string(where16.BeginReading(), where16.Length()),
       std::u16string(url16.BeginReading(), url16.Length())});
  op.setSource();
  TaintFlow flow(op);
  mFlows.AppendElement(std::make_pair(key, flow));
  return flow;
}

void ReflectionScanner::TaintSpans(
    Document* aDoc, const nsTArray<ReflectionMatcher::Match>& aMatches,
    uint32_t aOffset, ReflectionWhere aWhere,
    nsTArray<ReflectionTaintSpan>& aOut, Span<const char16_t> aText) {
  if (!ReflectionTaintActive() || !HasCandidates()) {
    return;
  }
  for (const ReflectionMatcher::Match& match : aMatches) {
    bool urlEcho = aText.IsEmpty() || UrlEcho(aText, match, aWhere);
    for (const ReflectionMatcher::Owner& owner :
         Matcher().Owners(match.mNeedle)) {
      const net::ReflectionCandidate& candidate =
          mData->Data().candidates()[owner.mCandidate];
      if (candidate.path() && urlEcho) {
        continue;
      }
      if (candidate.taint()) {
        aOut.AppendElement(ReflectionTaintSpan{
            match.mBegin + aOffset, match.mEnd + aOffset,
            FlowFor(aDoc, owner.mCandidate, aWhere)});
      }
    }
  }
}

void ReflectionScanner::TaintBytes(Document* aDoc, Span<const uint8_t> aBytes,
                                   uint32_t aMinEnd, StringTaint& aTaint) {
  nsTArray<ReflectionMatcher::Match> matches;
  Scan(aDoc, AsChars(aBytes), aMinEnd, ReflectionWhere::ResponseBody, &matches);
  if (!matches.IsEmpty()) {
    Overlay(aDoc, matches, 0, ReflectionWhere::ResponseBody, aTaint);
  }
}

// A page can read a header many times, which is one reflection.
void ReflectionScanner::TaintHeader(Document* aDoc, nsACString& aValue) {
  size_t index = mHeaders.IndexOf(aValue);
  if (index == mHeaders.NoIndex) {
    index = mHeaders.Length();
    nsCString& value = *mHeaders.AppendElement(aValue);
    nsTArray<ReflectionMatcher::Match> matches;
    Scan(aDoc, Span<const char>(value), 0, ReflectionWhere::ResponseHeader,
         &matches);
    if (!matches.IsEmpty()) {
      Overlay(aDoc, matches, 0, ReflectionWhere::ResponseHeader, value.Taint());
    }
  }
  aValue = mHeaders[index];
}

bool ReflectionScanner::Overlay(
    Document* aDoc, const nsTArray<ReflectionMatcher::Match>& aMatches,
    uint32_t aOffset, ReflectionWhere aWhere, StringTaint& aTaint,
    Span<const char16_t> aText) {
  nsTArray<ReflectionTaintSpan> spans;
  TaintSpans(aDoc, aMatches, aOffset, aWhere, spans, aText);
  for (const ReflectionTaintSpan& span : spans) {
    aTaint.overlay(span.mBegin, span.mEnd, span.mFlow);
  }
  return !spans.IsEmpty();
}

DocumentReflectionState::DocumentReflectionState() = default;

DocumentReflectionState::~DocumentReflectionState() = default;

void DocumentReflectionState::SetData(ReflectionData* aData) {
  mScanner = MakeUnique<ReflectionScanner>(aData);
}

bool DocumentReflectionState::HasCandidates() const {
  return mScanner && mScanner->HasCandidates();
}

void DocumentReflectionState::Defer(const ReflectionRecord& aRecord) {
  for (Deferred& deferred : mDeferred) {
    if (SameRecord(deferred.mRecord, aRecord)) {
      deferred.mCount++;
      return;
    }
  }
  if (mDeferred.Length() >= kMaxDeferred) {
    mDeferredDrops.mRecords++;
    return;
  }
  mDeferred.AppendElement(Deferred{aRecord, 1});
}

void DocumentReflectionState::ReleaseInto(Document* aDoc) {
  nsTArray<Deferred> deferred = std::move(mDeferred);
  const ReflectionDrops drops = mDeferredDrops;
  mDeferredDrops = ReflectionDrops();
  for (const Deferred& entry : deferred) {
    RecordNow(aDoc, entry.mRecord, entry.mCount);
  }
  AddReflectionDrops(ReceivingWindow(aDoc), drops);
}

bool DocumentReflectionState::Budget(Document* aDoc, uint32_t aUnits) {
  if (mScannedUnits + aUnits > kMaxScannedUnits) {
    mScannedUnits = kMaxScannedUnits;
    CountDrops(aDoc, {1, 0});
    return false;
  }
  mScannedUnits += aUnits;
  return true;
}

void DocumentReflectionState::ScanText(Document* aDoc, Text* aNode,
                                       uint32_t aOldLength,
                                       ReflectionWhere aWhere) {
  uint32_t newLength = aNode->TextLength();
  bool continues = aNode == mLastText && aOldLength == mLastTextEnd;
  mLastText = aNode;
  mLastTextEnd = newLength;
  if (!HasCandidates() || newLength <= aOldLength) {
    return;
  }
  uint32_t overlap = 0;
  if (continues) {
    uint32_t maxLength = mScanner->MaxLength16();
    overlap = std::min(aOldLength, maxLength > 0 ? maxLength - 1 : 0);
  }
  uint32_t start = aOldLength - overlap;
  // The URL echo test of a path candidate reads the text before a match.
  uint32_t context = std::min(start, mScanner->EchoContext16());
  start -= context;
  if (!Budget(aDoc, newLength - start)) {
    return;
  }
  nsAutoString text;
  aNode->GetCharacterDataBuffer()->AppendTo(text, start, newLength - start);
  Span<const char16_t> span(text.BeginReading(), text.Length());
  nsTArray<ReflectionMatcher::Match> matches;
  mScanner->Scan(aDoc, span, overlap + context, aWhere, &matches, context);
  nsTArray<ReflectionTaintSpan> spans;
  mScanner->TaintSpans(aDoc, matches, start, aWhere, spans, span);
  for (const ReflectionTaintSpan& span : spans) {
    aNode->OverlayTaint(span.mBegin, span.mEnd, span.mFlow);
  }
}

bool DocumentReflectionState::ScanValue(Document* aDoc, nsAString& aValue,
                                        ReflectionWhere aWhere) {
  if (!HasCandidates() || !Budget(aDoc, aValue.Length())) {
    return false;
  }
  Span<const char16_t> span(aValue.BeginReading(), aValue.Length());
  nsTArray<ReflectionMatcher::Match> matches;
  mScanner->Scan(aDoc, span, 0, aWhere, &matches);
  return !matches.IsEmpty() &&
         mScanner->Overlay(aDoc, matches, 0, aWhere, aValue.Taint(), span);
}

}  // namespace mozilla::dom
