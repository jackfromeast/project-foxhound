/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: input reports, the DOM side of the __inputreport channel. A report
 * point in a getter or method that page script calls records the read of an
 * input. Records are kept per global, deduplicated, bounded, and delivered as
 * trusted __inputreport events once per microtask. See
 * taint/docs/InputReports.md.
 */

#ifndef mozilla_dom_InputReport_h
#define mozilla_dom_InputReport_h

#include "js/TypeDecls.h"
#include "mozilla/ErrorResult.h"
#include "mozilla/Maybe.h"
#include "mozilla/StaticPrefs_tainting.h"
#include "mozilla/UniquePtr.h"
#include "nsISupportsImpl.h"
#include "nsString.h"
#include "nsTArray.h"

class nsGlobalWindowInner;
class nsIGlobalObject;
class nsIURI;
class StringTaint;

namespace JS {
struct InputRecord;
}

namespace mozilla::dom {

class Document;

enum class InputReportKind : uint8_t {
  Read,
  Enumerate,
  Property,
  Compare,
  Lookup,
  Reflection,
  // A comparison of the sender of a message with a window.
  Sender,
  Throw,
  // A name that nothing has, and one that an element has or comes before.
  UndefinedLookup,
  Clobbering
};

struct RecentPlace;

// A read of an input, as its report point describes it. Every pointer is
// borrowed for the call only.
struct InputRead {
  InputReportKind mKind = InputReportKind::Read;
  // Static strings.
  const char* mSource = nullptr;
  const char* mOperation = nullptr;
  // The key the page asked for, if any.
  const nsAString* mKey = nullptr;
  const nsACString* mKeyUTF8 = nullptr;
  // The listed names of an enumeration.
  const nsTArray<nsString>* mNames = nullptr;
  const nsTArray<nsCString>* mNamesUTF8 = nullptr;
  // The attributes of the frame that a sender was compared with, both or none.
  const nsString* mFrameName = nullptr;
  const nsString* mFrameSrc = nullptr;
  // Whether a sender was compared in a later task than that which read it.
  bool mIsOfLaterTask = false;
  // What tells a repeat of a comparison of windows, when the engine has its
  // place.
  const RecentPlace* mWindowCheck = nullptr;
  bool mPresent = false;
  // Where in the text a search began that did not look at all of it.
  Maybe<uint32_t> mPosition;
  uint64_t mMarkId = 0;
  const char* mVia = nullptr;
  bool mInputNames = false;
  // The flags of a RegExp needle of a compare record.
  const char* mFlags = nullptr;
  // "number" for a compare record whose needle is a number. Static.
  const char* mNeedleType = nullptr;
  // The error of a throw record, as String(error) gives it.
  const nsACString* mError = nullptr;
  // Of a lookup record, whose table is read from it.
  const JS::InputRecord* mLookup = nullptr;
  // The number of values, for reads that return several.
  Maybe<uint32_t> mCount;
  Maybe<bool> mValueMatch;
  // The value read, for the excerpt, or a tag for a value that is no string.
  const nsAString* mValue = nullptr;
  const nsACString* mValueUTF8 = nullptr;
  const char* mValueTag = nullptr;
  // Where mValue begins in its text.
  uint32_t mValueBegin = 0;
  // JS::HashInputText of the text when mValue is only a part of it.
  Maybe<uint32_t> mValueHash;
  // Of a comparison, its record of the engine.
  const JS::InputRecord* mCompare = nullptr;
  // The record of the engine when CountRecent can count its repeats.
  const JS::InputRecord* mRepeats = nullptr;
  // What tells the step that the value came out of: its number, or else the
  // taint, or else that of |mValue| or |mValueUTF8|. Of a comparison of two
  // inputs also the taint of the other one.
  uint32_t mLastStep = 0;
  const StringTaint* mTaint = nullptr;
  const StringTaint* mOtherTaint = nullptr;
  // How long the texts with these taints are, or 0 when nobody said.
  uint32_t mTextLength = 0;
  uint32_t mOtherTextLength = 0;
  // Of a record of the engine, its |senders| and |objectFlow|.
  uint32_t mSenders = 0;
  const TaintFlow* mObjectFlow = nullptr;
  // The attacker sources of the value, or of the object a miss was made on.
  const nsTArray<nsCString>* mTaintSources = nullptr;
  // Of a comparison of two inputs: the sources of the other one. When it is no
  // key, also its text for the excerpt unless it is of a cookie, and where that
  // begins.
  const nsTArray<nsCString>* mOtherSources = nullptr;
  const nsAString* mOtherValue = nullptr;
  uint32_t mOtherValueBegin = 0;

  bool HasOtherInput() const {
    return mOtherSources && !mOtherSources->IsEmpty();
  }
  // A derived object is an input only when it carries an attacker source.
  bool mNeedsAttackerSource = false;
  // A compare or lookup record whose input carries no attacker source but
  // cookie and storage ones.
  bool mCookieInput = false;
  // MessageEvent only.
  const char* mChannel = nullptr;
  const nsAString* mOrigin = nullptr;
  Maybe<bool> mTrusted;
};

inline bool InputReportsEnabled() {
  return StaticPrefs::tainting_input_report_enabled();
}

// Records a read by the calling script. Call only when InputReportsEnabled().
void ReportInputRead(const InputRead& aRead);

// A read whose result comes later, as from a promise. Capture() takes the
// reader and the site from the calling script and returns null when the read
// is excluded. Complete() records the read with them once the result is known.
class DeferredInputRead final {
 public:
  NS_INLINE_DECL_REFCOUNTING(DeferredInputRead)

  static already_AddRefed<DeferredInputRead> Capture();
  void Complete(const InputRead& aRead);

 private:
  struct Data;
  explicit DeferredInputRead(UniquePtr<Data>&& aData);
  ~DeferredInputRead();
  UniquePtr<Data> mData;
};

// Records a whole-value read of a string input: no key, present when the value
// is not empty, the value's attacker sources and an excerpt.
void ReportValueRead(const char* aSource, const nsAString& aValue);
void ReportValueRead(const char* aSource, const nsACString& aValue);

// Records a whole-value read of a JS value with no key: a string's excerpt and
// attacker sources, or a type tag such as [object] for other values.
void ReportJSValueRead(JSContext* aCx, const char* aSource,
                       const char* aOperation, JS::Handle<JS::Value> aValue,
                       bool aPresent);

// Records a read of a component of a URL object or a link. Its URI makes it
// an input only when the value, or else the whole URI, carries an attacker
// source.
void ReportURLRead(const char* aSource, const char* aOperation,
                   const nsACString& aValue, nsIURI* aURI);

// Notes that the calling script read the window that sent a message, so that its
// comparisons of this window are recorded. Call only when InputReportsEnabled().
class BrowsingContext;
void NoteMessageSender(BrowsingContext* aSender);

// Records that the URL constructor threw a TypeError on aText. Call only when
// InputReportsEnabled().
void ReportInvalidURL(const nsACString& aText);

// Reports a whole-value read when the getter returns without throwing, on
// every return path.
template <typename T>
class MOZ_RAII AutoReportValueRead final {
 public:
  AutoReportValueRead(const char* aSource, const T& aValue,
                      const ErrorResult& aRv)
      : mSource(aSource), mValue(aValue), mRv(aRv) {}

  ~AutoReportValueRead() {
    if (MOZ_UNLIKELY(InputReportsEnabled()) && !mRv.Failed()) {
      ReportValueRead(mSource, mValue);
    }
  }

 private:
  const char* mSource;
  const T& mValue;
  const ErrorResult& mRv;
};

struct ReflectionRecord;

// Adds a "reflection" record aCount times, with its input URL already cut for
// the receiving document. See dom/tainting/InputReflection.h.
void AddReflectionRecord(nsIGlobalObject* aGlobal,
                         const ReflectionRecord& aRecord, uint32_t aCount);

// What a response's reflections lost before they reached a buffer: records, and
// values of the request that nothing looked for.
struct ReflectionDrops {
  uint32_t mRecords = 0;
  uint32_t mValues = 0;

  bool IsEmpty() const { return mRecords == 0 && mValues == 0; }
};
void AddReflectionDrops(nsIGlobalObject* aGlobal, const ReflectionDrops& aDrops);

// Counts values of localStorage whose inputs were forgotten.
void AddStoredInputDrops(nsIGlobalObject* aGlobal, uint32_t aValues);

// What a taint report carries of the document it is made in: the id that the
// input reports of the document have too, and the next number of their count.
struct TaintReportIds {
  nsString mDoc;
  double mSeq;
};
// |aSeq| is the number of a flow in a dedicated worker, which took it there, or
// 0.
TaintReportIds NextTaintReportIds(nsIGlobalObject* aGlobal, double aSeq);

// The window that also gets the reports of an about:, data: or javascript:
// document (srcdoc is about:srcdoc): its parent, when that covers the
// document's principal.
nsGlobalWindowInner* ParentCopyTarget(Document* aDoc);

// Delivers the pending records of aGlobal now, or as soon as script may run.
MOZ_CAN_RUN_SCRIPT_BOUNDARY void FlushInputReports(nsIGlobalObject* aGlobal);

// Notes that |aAnswer|, an element, a list of elements or the window of a
// frame, is what a window or an object with a named getter gave for the name
// |aId|.
void NoteNameOfElement(JSContext* aCx, JS::Handle<JSObject*> aObject,
                       JS::Handle<jsid> aId, JS::Handle<JS::Value> aAnswer);

// Installs the engine callbacks (js/friend/TaintInputReport.h) on a context.
void InstallInputReportCallbacks(JSContext* aCx);

// Unregisters main-thread pref observers installed with aCx.
void UninstallInputReportCallbacks(JSContext* aCx);

}  // namespace mozilla::dom

#endif  // mozilla_dom_InputReport_h
