/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: the content-process side of Wave 4. Documents, scripts, fetch and
 * XHR scan what a response wrote back for the request parameters the parent
 * gave it, and record each reflection as a "reflection" __inputreport record.
 * See taint/docs/InputReports.md.
 */

#ifndef mozilla_dom_InputReflection_h
#define mozilla_dom_InputReflection_h

#include "mozilla/RefPtr.h"
#include "mozilla/Span.h"
#include "mozilla/UniquePtr.h"
#include "mozilla/dom/InputReport.h"
#include "mozilla/dom/ReflectionMatcher.h"
#include "mozilla/dom/ReflectionTypes.h"
#include "Taint.h"
#include "nsString.h"
#include "nsTArray.h"

namespace mozilla::dom {

class Document;
class ReflectionData;
class Text;

struct ReflectionRecord {
  nsCString mKey;
  bool mKeyCut = false;
  nsCString mCanary;
  ReflectionWhere mWhere = ReflectionWhere::Text;
  // As the parent sent it; cut for the receiving document when recorded.
  nsCString mInputUrl;
  bool mTainted = false;
  // A path segment that came back as part of a copy of the request URL.
  bool mUrlEcho = false;
};

// Records into aDoc's window, or keeps the record until aDoc releases its
// records after the document element was inserted.
void RecordReflection(Document* aDoc, const ReflectionRecord& aRecord);

// Records the header reflections of aData. Set-Cookie ones only when
// aWithSetCookie.
void RecordPendingReflections(Document* aDoc, const ReflectionData* aData,
                              bool aWithSetCookie);

// Scans what a network append added to aNode, which held aOldLength units
// before, and taints what it finds. Text under <style> is skipped, text under
// <script> is an inline script, and then the node is marked reported unless
// it held taint from script that was not reported before the append.
void ScanNetworkText(Document* aDoc, Text* aNode, uint32_t aOldLength,
                     bool aHadUnreportedTaint);

// Scans an attribute value that the network parse is about to set, and
// taints what it finds in aValue. Returns whether it added taint.
bool ScanNetworkValue(Document* aDoc, nsAString& aValue,
                      ReflectionWhere aWhere);

// A span of a scanned text and the flow that reflection taint puts on it.
struct ReflectionTaintSpan {
  uint32_t mBegin;
  uint32_t mEnd;
  TaintFlow mFlow;
};

// Scans buffers of one response for the candidates of its reflection data.
class ReflectionScanner final {
 public:
  explicit ReflectionScanner(ReflectionData* aData);
  ~ReflectionScanner();

  bool HasCandidates() const;
  uint32_t MaxLength16();
  // How many units before a match the URL echo test of a path candidate
  // reads.
  uint32_t EchoContext16();

  // Records the matches that end after aMinEnd and start at or after
  // aMinBegin, and appends them to aMatches when it is not null.
  void Scan(Document* aDoc, Span<const char16_t> aText, uint32_t aMinEnd,
            ReflectionWhere aWhere,
            nsTArray<ReflectionMatcher::Match>* aMatches = nullptr,
            uint32_t aMinBegin = 0);
  void Scan(Document* aDoc, Span<const char> aText, uint32_t aMinEnd,
            ReflectionWhere aWhere,
            nsTArray<ReflectionMatcher::Match>* aMatches = nullptr);

  // Appends a server.reflection span for each match of a candidate the
  // parent marked for taint, aOffset units into the text. A value that
  // several keys carried gets one span per key. With aText, the scanned text,
  // a path candidate's match that is a URL echo gets none.
  void TaintSpans(Document* aDoc,
                  const nsTArray<ReflectionMatcher::Match>& aMatches,
                  uint32_t aOffset, ReflectionWhere aWhere,
                  nsTArray<ReflectionTaintSpan>& aOut,
                  Span<const char16_t> aText = {});

  // Overlays those spans on aTaint. Returns whether it added taint.
  bool Overlay(Document* aDoc,
               const nsTArray<ReflectionMatcher::Match>& aMatches,
               uint32_t aOffset, ReflectionWhere aWhere, StringTaint& aTaint,
               Span<const char16_t> aText = {});

  // Both for the bytes of an answer: records the values that end after aMinEnd,
  // and taints them.
  void TaintBytes(Document* aDoc, Span<const uint8_t> aBytes, uint32_t aMinEnd,
                  StringTaint& aTaint);
  // Both for the value of a header of the answer.
  void TaintHeader(Document* aDoc, nsACString& aValue);

 private:
  const ReflectionMatcher& Matcher();
  template <typename CharT>
  void ScanImpl(Document* aDoc, Span<const CharT> aText, uint32_t aMinEnd,
                ReflectionWhere aWhere,
                nsTArray<ReflectionMatcher::Match>* aMatches,
                uint32_t aMinBegin);
  // Whether the match is a URL echo for any path candidate it belongs to.
  template <typename CharT>
  bool UrlEcho(Span<const CharT> aText, const ReflectionMatcher::Match& aMatch,
               ReflectionWhere aWhere);
  template <typename CharT>
  void RecordMatch(Document* aDoc, Span<const CharT> aText,
                   const ReflectionMatcher::Match& aMatch,
                   ReflectionWhere aWhere);

  TaintFlow FlowFor(Document* aDoc, uint32_t aCandidate,
                    ReflectionWhere aWhere);

  RefPtr<ReflectionData> mData;
  UniquePtr<ReflectionMatcher> mMatcher;
  // One flow per candidate and where, keyed by candidate << 8 | where.
  nsTArray<std::pair<uint32_t, TaintFlow>> mFlows;
  // The values of headers that were searched, with what was found.
  nsTArray<nsCString> mHeaders;
};

// A network-loaded document's Wave 4 state: the scanner of its own response,
// the records it holds until its document element was inserted, and the
// last text node its network parse appended to.
class DocumentReflectionState final {
 public:
  static constexpr uint32_t kMaxDeferred = 1024;
  static constexpr uint64_t kMaxScannedUnits = 8 * 1024 * 1024;

  DocumentReflectionState();
  ~DocumentReflectionState();

  // Takes the document's own response data: its candidates, and its header
  // reflections as deferred records.
  void SetData(ReflectionData* aData);

  bool HasCandidates() const;

  void Defer(const ReflectionRecord& aRecord);
  void DeferDrops(const ReflectionDrops& aDrops) {
    mDeferredDrops.mRecords += aDrops.mRecords;
    mDeferredDrops.mValues += aDrops.mValues;
  }

  // Records the deferred records into aDoc's window.
  void ReleaseInto(Document* aDoc);

  // Scans what a network append added to aNode, which held aOldLength units.
  void ScanText(Document* aDoc, Text* aNode, uint32_t aOldLength,
                ReflectionWhere aWhere);

  // Scans an attribute value the network parse is about to set.
  bool ScanValue(Document* aDoc, nsAString& aValue, ReflectionWhere aWhere);

 private:
  // Takes aUnits of a text to scan, or counts the text as left out.
  bool Budget(Document* aDoc, uint32_t aUnits);

  struct Deferred {
    ReflectionRecord mRecord;
    uint32_t mCount;
  };

  UniquePtr<ReflectionScanner> mScanner;
  nsTArray<Deferred> mDeferred;
  ReflectionDrops mDeferredDrops;
  // Identity only, never dereferenced.
  const Text* mLastText = nullptr;
  uint32_t mLastTextEnd = 0;
  uint64_t mScannedUnits = 0;
};

}  // namespace mozilla::dom

#endif  // mozilla_dom_InputReflection_h
