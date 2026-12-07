/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/dom/InputReflection.h"

#include <type_traits>

#include "mozilla/BasePrincipal.h"
#include "mozilla/dom/CharacterDataBuffer.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/InputReport.h"
#include "mozilla/dom/ReflectionCandidates.h"
#include "mozilla/dom/ReflectionData.h"
#include "mozilla/dom/Text.h"
#include "nsGkAtoms.h"
#include "nsGlobalWindowInner.h"
#include "nsIPrincipal.h"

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

bool SameRecord(const ReflectionRecord& aA, const ReflectionRecord& aB) {
  return aA.mWhere == aB.mWhere && aA.mKey == aB.mKey &&
         aA.mCanary == aB.mCanary && aA.mInputUrl == aB.mInputUrl;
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
  if (uint32_t dropped = aData->Data().droppedPending()) {
    if (!aDoc->ReflectionRecordsReleased()) {
      aDoc->EnsureReflectionState().DeferDrops(dropped);
    } else if (nsGlobalWindowInner* window = ReceivingWindow(aDoc)) {
      AddReflectionDrops(window, dropped);
    }
  }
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
    RecordReflection(aDoc, record);
  }
}

void ScanNetworkText(Document* aDoc, Text* aNode, uint32_t aOldLength) {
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
}

void ScanNetworkValue(Document* aDoc, const nsAString& aValue,
                      ReflectionWhere aWhere) {
  if (DocumentReflectionState* state =
          aDoc ? aDoc->GetReflectionState() : nullptr) {
    state->ScanValue(aDoc, aValue, aWhere);
  }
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
    record.mTainted = candidate.taint();
    RecordReflection(aDoc, record);
  }
}

template <typename CharT>
void ReflectionScanner::ScanImpl(Document* aDoc, Span<const CharT> aText,
                                 uint32_t aMinEnd, ReflectionWhere aWhere,
                                 nsTArray<ReflectionMatcher::Match>* aMatches) {
  if (!HasCandidates() || aText.IsEmpty()) {
    return;
  }
  nsTArray<ReflectionMatcher::Match> matches;
  Matcher().Scan(aText, aMinEnd, matches);
  for (const ReflectionMatcher::Match& match : matches) {
    RecordMatch(aDoc, aText, match, aWhere);
  }
  if (aMatches) {
    aMatches->AppendElements(matches);
  }
}

void ReflectionScanner::Scan(Document* aDoc, Span<const char16_t> aText,
                             uint32_t aMinEnd, ReflectionWhere aWhere,
                             nsTArray<ReflectionMatcher::Match>* aMatches) {
  ScanImpl(aDoc, aText, aMinEnd, aWhere, aMatches);
}

void ReflectionScanner::Scan(Document* aDoc, Span<const char> aText,
                             uint32_t aMinEnd, ReflectionWhere aWhere,
                             nsTArray<ReflectionMatcher::Match>* aMatches) {
  ScanImpl(aDoc, aText, aMinEnd, aWhere, aMatches);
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
    mDeferredDropped++;
    return;
  }
  mDeferred.AppendElement(Deferred{aRecord, 1});
}

void DocumentReflectionState::ReleaseInto(Document* aDoc) {
  nsTArray<Deferred> deferred = std::move(mDeferred);
  uint32_t dropped = mDeferredDropped;
  mDeferredDropped = 0;
  for (const Deferred& entry : deferred) {
    RecordNow(aDoc, entry.mRecord, entry.mCount);
  }
  if (dropped != 0) {
    if (nsGlobalWindowInner* window = ReceivingWindow(aDoc)) {
      AddReflectionDrops(window, dropped);
    }
  }
}

bool DocumentReflectionState::Budget(uint32_t aUnits) {
  if (mScannedUnits + aUnits > kMaxScannedUnits) {
    mScannedUnits = kMaxScannedUnits;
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
  if (!Budget(newLength - start)) {
    return;
  }
  nsAutoString text;
  aNode->GetCharacterDataBuffer()->AppendTo(text, start, newLength - start);
  mScanner->Scan(aDoc, Span(text.BeginReading(), text.Length()), overlap,
                 aWhere);
}

void DocumentReflectionState::ScanValue(Document* aDoc, const nsAString& aValue,
                                        ReflectionWhere aWhere) {
  if (!HasCandidates() || !Budget(aValue.Length())) {
    return;
  }
  mScanner->Scan(aDoc, Span(aValue.BeginReading(), aValue.Length()), 0, aWhere);
}

}  // namespace mozilla::dom
