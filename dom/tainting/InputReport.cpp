/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/dom/InputReport.h"

#include <algorithm>
#include <array>
#include <type_traits>
#include <utility>

#include "Taint.h"
#include "TaintReport.h"
#include "WayOfText.h"
#include "js/Array.h"
#include "js/HeapAPI.h"
#include "js/PropertyAndElement.h"
#include "js/String.h"
#include "js/friend/TaintCanary.h"
#include "js/friend/TaintInputReport.h"
#include "jsapi.h"
#include "mozilla/BasePrincipal.h"
#include "mozilla/CycleCollectedJSContext.h"
#include "mozilla/EventDispatcher.h"
#include "mozilla/HashFunctions.h"
#include "mozilla/Preferences.h"
#include "mozilla/RandomNum.h"
#include "mozilla/StaticPrefs_javascript.h"
#include "mozilla/StaticPrefs_tainting.h"
#include "mozilla/ThreadLocal.h"
#include "mozilla/TimeStamp.h"
#include "mozilla/dom/BrowsingContext.h"
#include "mozilla/dom/CustomEvent.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/Element.h"
#include "mozilla/dom/InputReflection.h"
#include "mozilla/dom/PrototypeList.h"
#include "mozilla/dom/RemoteObjectProxy.h"
#include "mozilla/dom/ScriptSettings.h"
#include "mozilla/dom/WorkerCommon.h"
#include "mozilla/dom/WorkerPrivate.h"
#include "mozilla/dom/WorkerScope.h"
#include "mozilla/dom/workerinternals/RuntimeService.h"
#include "nsClassHashtable.h"
#include "nsContentUtils.h"
#include "nsGkAtoms.h"
#include "nsGlobalWindowInner.h"
#include "nsIGlobalObject.h"
#include "nsIScriptError.h"
#include "nsIURI.h"
#include "nsJSPrincipals.h"
#include "nsJSUtils.h"
#include "nsPIDOMWindow.h"
#include "nsTHashMap.h"
#include "nsTHashSet.h"
#include "nsTaintingUtils.h"
#include "nsThreadUtils.h"
#include "xpcpublic.h"

namespace mozilla::dom {

namespace {

// Budgets, see "Dedup, budgets and dropped counts" in
// taint/docs/InputReports.md.
constexpr uint32_t kDistinctKeysPerKind = 4096;
constexpr uint32_t kMaxRepeatRecordsPerObject = 256;
constexpr uint32_t kRepeatRecords = 4096;
// A place that compares keeps so many needles of each input. An Array search
// compares one input with a whole allowlist, which a reader needs in full.
constexpr uint32_t kMaxNeedlesPerInput = 32;
constexpr uint32_t kMaxNeedlesPerArraySearch = 96;
// So many inputs of one place have needles of their own. Further ones share them
// with those of the same sources.
constexpr uint32_t kMaxInputsPerCompareSite = 16;
// So many needles more are kept when they matched.
constexpr uint32_t kMaxFurtherMatches = 32;
constexpr uint32_t kMaxTablesPerLookupSite = 32;
constexpr uint32_t kTableNameCut = 64;
// One place records so many different values at once, and then one more for
// each second, so that a page's own traffic never fills a place for good.
constexpr uint32_t kValuesAtOnce = 5;
// And of so many repeats of these values the events tell when they were, with
// one more for each second. A document has room for so many, and then for some
// more each second.
constexpr uint32_t kTimesAtOnce = 8;
constexpr uint32_t kTimesOfDocument = 8192;
constexpr uint32_t kTimesOfDocumentPerSecond = 64;
// Records that one busy place could make without end have budgets of their own
// (OwnBudget), and take nothing from those of the others.
constexpr uint32_t kOwnRecords = 4096;
constexpr size_t kOwnBytes = 1024 * 1024;
// Of lookups of names that others can supply. A script asks for all its names
// before the first event leaves.
constexpr uint32_t kNameLookupRecords = 32768;
constexpr size_t kNameLookupBytes = 32 * 1024 * 1024;
constexpr uint32_t kNameLookupStacks = 65536;
constexpr size_t kNameLookupStackBytes = 64 * 1024 * 1024;
// So many computed names of one place have a record, and then as many for each
// kNamesCallers nearest callers: a cache is filled by the same ones, but a
// function that reads all settings of a page has others for each name, behind
// the two or three steps of a library, as get() and baseGet().
constexpr uint32_t kMaxNamesPerPlace = 64;
constexpr size_t kNamesCallers = 3;
// And so many places of one name that a document or a form has itself, or that
// is a field of a property descriptor.
constexpr uint32_t kMaxPlacesPerName = 32;
// Of the others so many are told apart, to count them.
constexpr uint32_t kMaxOthers = 4096;
constexpr uint32_t kMaxLeftOut = 65536;
constexpr size_t kKnownLookups = 65536;
// The places that a record tells below its own, how many different stacks of
// them a name at a place has, and how many hashes that led to one of these are
// known.
constexpr uint32_t kCallers = 8;
constexpr uint32_t kStacksOfName = 8;
constexpr size_t kKnownStacks = 16;
// A document tells so many stacks, each once, and so many bytes of them between
// two events.
constexpr uint32_t kStacks = 16384;
constexpr size_t kStackBytes = 4 * 1024 * 1024;
// And so many steps of the texts that code tests.
constexpr uint32_t kStepsOfTexts = 32768;
constexpr uint32_t kStepsOfTextsPerSecond = 256;
// A text can have thousands of flows. So many nodes of them are looked at for
// each text, and behind them so many for a document.
constexpr size_t kLooksOfText = 512;
constexpr uint32_t kMoreLooks = 65536;
constexpr uint32_t kMoreLooksPerSecond = 4096;
// How many checks of a sender are looked at after each read of a source. A page
// can read it once and hand it to several handlers.
constexpr uint32_t kChecksPerSourceRead = 8;
constexpr uint32_t kKeylessSitesPerSource = 256;
// The senders of messages that a document remembers.
constexpr size_t kMaxSenders = 64;
constexpr size_t kRepeatedChecks = 256;
// The sources whose values are compare inputs only for cookies, behind
// tainting.input_comparisons.cookies (js/src/vm/InputCompare.cpp).
constexpr uint32_t kCookieAndStorageSourceMask = kStoredAttackerSourceMask;
constexpr uint32_t kEnumerateRecords = 1024;
constexpr uint32_t kDedupEntries = 65536;
constexpr size_t kByteCap = 4 * 1024 * 1024;
constexpr uint32_t kKeyCut = 256;
constexpr uint32_t kCanaryCut = 512;
constexpr uint32_t kExcerptCut = 128;
constexpr uint32_t kFilenameCut = 2048;
constexpr uint32_t kFunctionCut = 160;
constexpr uint32_t kNamesMax = 256;
constexpr size_t kEntryOverhead = 64;

// Cut at a UTF-16 boundary that does not split a surrogate pair.
void CutTo(nsString& aString, uint32_t aMax, bool* aCut = nullptr) {
  if (aString.Length() <= aMax) {
    return;
  }
  uint32_t length = aMax;
  if (NS_IS_HIGH_SURROGATE(aString[length - 1])) {
    length--;
  }
  aString.Truncate(length);
  if (aCut) {
    *aCut = true;
  }
}

// A copy of the characters without their taint, so that a consumer's handling
// of a record never enters later flows.
void CopyUntainted(const nsAString& aFrom, nsString& aTo) {
  aTo.Assign(aFrom.BeginReading(), aFrom.Length());
  aTo.Taint().clear();
}

void CopyUntaintedUTF8(const nsACString& aFrom, nsString& aTo) {
  CopyUTF8toUTF16(aFrom, aTo);
  aTo.Taint().clear();
}

// Every object of an event's detail has a null prototype, so that values or
// setters a page puts on Object.prototype never show through as fields.
JSObject* NewNullProtoObject(JSContext* aCx) {
  return JS_NewObjectWithGivenProto(aCx, nullptr, nullptr);
}

bool DefineBool(JSContext* aCx, JS::Handle<JSObject*> aObj, const char* aName,
                bool aValue) {
  JS::Rooted<JS::Value> value(aCx, JS::BooleanValue(aValue));
  return JS_DefineProperty(aCx, aObj, aName, value, JSPROP_ENUMERATE);
}

struct Dropped {
  uint32_t mExcerpt = 0;
  uint32_t mRepeat = 0;
  uint32_t mObjectRepeat = 0;
  uint32_t mKeylessSite = 0;
  uint32_t mKindBudget = 0;
  uint32_t mDistinctKey = 0;
  uint32_t mBytes = 0;
  uint32_t mDedupTable = 0;
  uint32_t mZoneMarkCap = 0;
  uint32_t mObjectNamesCap = 0;
  uint32_t mCompareSiteCap = 0;
  uint32_t mLookupSiteCap = 0;
  uint32_t mLookupBudget = 0;
  uint32_t mReflectionValues = 0;
  uint32_t mComparedInputsBudget = 0;
  uint32_t mSenders = 0;
  uint32_t mStoredInputs = 0;
  uint32_t mCallers = 0;
  uint32_t mSteps = 0;
  uint32_t mUndefinedLookups = 0;
  uint32_t mUndefinedNamesCap = 0;
  uint32_t mUndefinedPlacesCap = 0;
  uint32_t mClobbering = 0;
  uint32_t mClobberingPlacesCap = 0;
  uint32_t mNameLookupCallers = 0;
  uint32_t mOom = 0;
  uint32_t mNoWindow = 0;

  void Add(const Dropped& aOther) {
    mExcerpt += aOther.mExcerpt;
    mRepeat += aOther.mRepeat;
    mObjectRepeat += aOther.mObjectRepeat;
    mKeylessSite += aOther.mKeylessSite;
    mKindBudget += aOther.mKindBudget;
    mDistinctKey += aOther.mDistinctKey;
    mBytes += aOther.mBytes;
    mDedupTable += aOther.mDedupTable;
    mZoneMarkCap += aOther.mZoneMarkCap;
    mObjectNamesCap += aOther.mObjectNamesCap;
    mCompareSiteCap += aOther.mCompareSiteCap;
    mLookupSiteCap += aOther.mLookupSiteCap;
    mLookupBudget += aOther.mLookupBudget;
    mReflectionValues += aOther.mReflectionValues;
    mComparedInputsBudget += aOther.mComparedInputsBudget;
    mSenders += aOther.mSenders;
    mStoredInputs += aOther.mStoredInputs;
    mCallers += aOther.mCallers;
    mSteps += aOther.mSteps;
    mUndefinedLookups += aOther.mUndefinedLookups;
    mUndefinedNamesCap += aOther.mUndefinedNamesCap;
    mUndefinedPlacesCap += aOther.mUndefinedPlacesCap;
    mClobbering += aOther.mClobbering;
    mClobberingPlacesCap += aOther.mClobberingPlacesCap;
    mNameLookupCallers += aOther.mNameLookupCallers;
    mOom += aOther.mOom;
    mNoWindow += aOther.mNoWindow;
  }
};

const char* ValueTag(const JS::Value& aValue) {
  if (aValue.isObject()) {
    return "[object]";
  }
  if (aValue.isNumber()) {
    return "[number]";
  }
  if (aValue.isBoolean()) {
    return "[boolean]";
  }
  if (aValue.isBigInt()) {
    return "[bigint]";
  }
  if (aValue.isSymbol()) {
    return "[symbol]";
  }
  return nullptr;
}

const char* KindName(InputReportKind aKind) {
  switch (aKind) {
    case InputReportKind::Read:
      return "read";
    case InputReportKind::Enumerate:
      return "enumerate";
    case InputReportKind::Property:
      return "property";
    case InputReportKind::Compare:
    case InputReportKind::Sender:
      return "compare";
    case InputReportKind::Lookup:
      return "lookup";
    case InputReportKind::Reflection:
      return "reflection";
    case InputReportKind::Throw:
      return "throw";
    case InputReportKind::UndefinedLookup:
      return "undefined_property_lookup";
    case InputReportKind::Clobbering:
      return "dom_clobbering_property";
  }
  MOZ_CRASH("Unexpected input report kind");
}

const char* TierName(JS::InputReadTier aTier) {
  switch (aTier) {
    case JS::InputReadTier::Interpreter:
      return "interp";
    case JS::InputReadTier::BaselineInterpreter:
      return "blinterp";
    case JS::InputReadTier::Baseline:
      return "baseline";
    case JS::InputReadTier::Ion:
      return "ion";
    case JS::InputReadTier::Wasm:
      return "wasm";
  }
  return "";
}

void HexDigest(const TaintMd5& aDigest, nsCString& aOut) {
  static const char kHex[] = "0123456789abcdef";
  aOut.Truncate();
  for (unsigned char byte : aDigest) {
    aOut.Append(kHex[byte >> 4]);
    aOut.Append(kHex[byte & 0xf]);
  }
}

// A place in the code of a page.
struct CodePlace {
  nsString mFilename;
  uint32_t mLine = 0;
  uint32_t mPos = 0;
  uint32_t mScriptLine = 0;
  uint32_t mScriptColumn = 0;
  nsString mFunction;
  nsCString mScriptHash;

  CodePlace() = default;
  explicit CodePlace(const TaintLocation& aLocation)
      : mFilename(aLocation.filename().data(), aLocation.filename().size()),
        mLine(aLocation.line()),
        mPos(aLocation.pos()),
        mScriptLine(aLocation.scriptStartLine()),
        mScriptColumn(aLocation.scriptStartColumn()),
        mFunction(aLocation.function().data(), aLocation.function().size()) {
    CutTo(mFilename, kFilenameCut);
    CutTo(mFunction, kFunctionCut);
    HexDigest(aLocation.scriptHash(), mScriptHash);
  }

  // Of all that is told of it. Code that is made anew, as by eval, has the
  // same.
  HashNumber Hash() const {
    return HashGeneric(HashString(mFilename), mLine, mPos, mScriptLine,
                       mScriptColumn, HashString(mFunction),
                       HashString(mScriptHash));
  }
  bool operator==(const CodePlace& aOther) const {
    return mLine == aOther.mLine && mPos == aOther.mPos &&
           mScriptLine == aOther.mScriptLine &&
           mScriptColumn == aOther.mScriptColumn &&
           mScriptHash == aOther.mScriptHash && mFunction == aOther.mFunction &&
           mFilename == aOther.mFilename;
  }

  // Without those of the object itself.
  size_t Bytes() const {
    return 2 * (mFilename.Length() + mFunction.Length()) + mScriptHash.Length();
  }
};

// The records of a document that take nothing from the budgets of the others:
// so many in all, and so many bytes between two events.
struct OwnBudget {
  uint32_t mRecords = 0;
  size_t mBytes = 0;
  uint32_t mMaxRecords = kOwnRecords;
  size_t mMaxBytes = kOwnBytes;

  bool HasRoom() const { return mRecords < mMaxRecords && mBytes < mMaxBytes; }
  void Take(size_t aBytes) {
    mRecords++;
    mBytes += aBytes;
  }
};

// How many more of something may be told. It is filled up with time, but only
// once for each event, so that code that repeats itself asks no clock.
class RoomInTime {
 public:
  explicit RoomInTime(uint32_t aMost) : mLeft(aMost) {}

  // |aSeconds| is the time of the document when its event began.
  bool Take(uint32_t aSeconds, uint32_t aMost, uint32_t aPerSecond) {
    if (aSeconds != mSeconds) {
      const uint64_t more = uint64_t(aSeconds - mSeconds) * aPerSecond;
      mLeft = uint32_t(std::min<uint64_t>(aMost, mLeft + more));
      mSeconds = aSeconds;
    }
    if (mLeft == 0) {
      return false;
    }
    mLeft--;
    return true;
  }

 private:
  uint32_t mLeft;
  uint32_t mSeconds = 0;
};

// Where the page read the origin that a record compares or looks up, or null.
const TaintLocation* OriginSiteOf(const InputRead& aRead) {
  const JS::InputRecord* record =
      aRead.mCompare ? aRead.mCompare : aRead.mLookup;
  return record ? record->originSite : nullptr;
}

HashNumber HashOfOriginSite(const InputRead& aRead) {
  const TaintLocation* site = OriginSiteOf(aRead);
  return site ? HashGeneric(site->line(), site->pos(), site->scriptStartLine(),
                            HashBytes(site->scriptHash().data(),
                                      site->scriptHash().size()))
              : 0;
}

// The callers of a read, by the number of their stack, and 0 when there was no
// room for it.
struct CallersOfRead {
  uint32_t mStack = 0;
  // Of a check of the origin of a message, the number of the place that read
  // it. It tells the listener when that is no caller any more, as behind an
  // await.
  uint32_t mOriginSite = 0;

  bool operator==(const CallersOfRead&) const = default;
};

// Where a text stood in the one that came out of a step, by the number of that
// one.
struct PlaceInText {
  uint32_t mStep;
  uint32_t mBegin;
  uint32_t mEnd;
};

// The number of the step that made a text, or 0, and where it was cut out. When
// the browser joined it without a step, also those of the other parts, with 0
// for one whose steps nobody here knows.
struct OriginOfText {
  uint32_t mLastStep = 0;
  Maybe<PlaceInText> mFrom;
  CopyableTArray<uint32_t> mBeside;
};

// A step that made a text, as an event tells it.
struct StepOfText {
  nsCString mOperation;
  // Names by which it read.
  nsTArray<nsString> mArguments;
  uint32_t mPlace = 0;
  // The numbers of its oldest and its newest run when it stands for several.
  uint32_t mFirstRun = 0;
  uint32_t mLastRun = 0;
  // The numbers of the steps before it, one for each input of the text.
  nsTArray<uint32_t> mAfter;
  // Whether steps between them are left out.
  bool mIsAfterGap = false;
  // Whether it stands for all further rounds of a loop too.
  bool mRepeats = false;
  // Of the text that it worked on.
  Maybe<PlaceInText> mFrom;

  size_t Bytes() const {
    size_t bytes = sizeof(*this) + mAfter.Length() * sizeof(uint32_t);
    for (const nsString& argument : mArguments) {
      bytes += sizeof(argument) + 2 * argument.Length();
    }
    return bytes;
  }
};

// The room of a document for new steps of texts.
struct RoomOfSteps {
  RoomInTime mSteps{kStepsOfTexts};
  RoomInTime mMoreLooks{kMoreLooks};
  // Of those that no event told yet.
  size_t mBytes = 0;

  bool Take(uint32_t aSeconds) {
    return mBytes < kStackBytes &&
           mSteps.Take(aSeconds, kStepsOfTexts, kStepsOfTextsPerSecond);
  }
};

// What a document tells once and names by a number: the stacks of its records,
// the steps of the texts that code tests, and the places in both. The numbers
// are those of the clock of the process, so that a window can tell those of its
// workers as they are.
class ToldOnce {
 public:
  // The numbers of the places of a stack, the nearest first, and 0 behind the
  // last.
  struct Stack {
    std::array<uint32_t, kCallers> mPlaces = {};

    HashNumber Hash() const {
      return HashBytes(mPlaces.data(), sizeof(mPlaces));
    }
    bool operator==(const Stack&) const = default;
  };
  // What no event told yet.
  struct News {
    nsTArray<std::pair<uint32_t, Stack>> mStacks;
    nsTArray<std::pair<uint32_t, StepOfText>> mSteps;
    nsTArray<std::pair<uint32_t, CodePlace>> mPlaces;

    bool IsEmpty() const {
      return mStacks.IsEmpty() && mSteps.IsEmpty() && mPlaces.IsEmpty();
    }
  };

  // The numbers of the callers of a read. New ones take room of |aBudget|.
  CallersOfRead Find(JSContext* aCx, const InputRead& aRead,
                     bool aWithOutermost, OwnBudget& aBudget);
  // Notes the steps that a text came out of, as far as no event told them.
  // Returns false beside its origin when some had no room.
  std::pair<OriginOfText, bool> AddSteps(const StringTaint& aTaint,
                                         uint32_t aLength, uint32_t aSeconds,
                                         RoomOfSteps& aSteps,
                                         OwnBudget& aPlaces);
  News Take();
  void Add(News&& aNews) {
    mNews.mStacks.AppendElements(std::move(aNews.mStacks));
    mNews.mSteps.AppendElements(std::move(aNews.mSteps));
    mNews.mPlaces.AppendElements(std::move(aNews.mPlaces));
  }

 private:
  // A frame of a script. Its place needs no look at the lines of the script
  // when the site is known.
  struct Site {
    uint32_t mSourceId = 0;
    uint32_t mSourceStart = 0;
    uint32_t mPcOffset = 0;
    uint32_t mFunctionHash = 0;

    HashNumber Hash() const {
      return HashGeneric(mSourceId, mSourceStart, mPcOffset, mFunctionHash);
    }
    bool operator==(const Site&) const = default;
  };

  uint32_t NumberOfFrame(const JS::InputReadCaller& aFrame, OwnBudget& aBudget);
  uint32_t NumberOfPlace(const TaintLocation& aLocation, OwnBudget& aBudget);

  struct Room {
    uint32_t mSeconds;
    RoomOfSteps& mSteps;
    OwnBudget& mPlaces;
  };
  // Each returns false when some had no room. |aNumbers| gets the number of
  // each step.
  bool AddWay(const WayOfText& aWay, nsTArray<uint32_t>& aNumbers, Room& aRoom);
  // Tells a step, unless an event has told the same. All before it have their
  // numbers.
  bool AddStep(const WayOfText& aWay, uint32_t aIndex,
               nsTArray<uint32_t>& aNumbers, Room& aRoom);
  uint32_t NewNumberOf(const WayOfText::Step& aStep);

  // The numbers of the steps, by a hash of the runs and of the steps before.
  // One that another text shows with others before it has another number there,
  // so that each text has a way of its own.
  nsTHashMap<uint64_t, uint32_t> mSteps;
  // The runs that gave their number to a step. Those up to |mLastForgotten| may
  // have done so too.
  nsTHashSet<uint32_t> mRunsOfSteps;
  uint32_t mLastForgotten = 0;
  // The last texts, which mostly come again: a hash of the flows of all ranges,
  // the number of the last step, that of the ranges, and its length.
  struct KnownText {
    HashNumber mFlows = 0;
    uint32_t mLastStep = 0;
    uint32_t mRanges = 0;
    uint32_t mLength = 0;
    bool operator==(const KnownText&) const = default;
  };
  static KnownText KnownTextOf(const StringTaint& aTaint, uint32_t aLength);
  std::array<std::pair<KnownText, OriginOfText>, 8> mLastTexts = {};
  size_t mNextText = 0;
  nsTHashMap<nsGenericHashKey<Site>, uint32_t> mSites;
  nsTHashMap<nsGenericHashKey<CodePlace>, uint32_t> mPlaces;
  nsTHashMap<nsGenericHashKey<Stack>, uint32_t> mStacks;
  News mNews;
};

// A number for a stack or a place, or 0 when the clock went past what they
// hold.
uint32_t NewNumber() {
  const uint64_t number = NextTaintNumber();
  return number <= UINT32_MAX ? uint32_t(number) : 0;
}

// The number of a place, or 0 when it is new and there is no room.
uint32_t ToldOnce::NumberOfPlace(const TaintLocation& aLocation,
                                 OwnBudget& aBudget) {
  CodePlace place(aLocation);
  if (const Maybe<uint32_t> known = mPlaces.MaybeGet(place)) {
    return *known;
  }
  const uint32_t number = aBudget.HasRoom() ? NewNumber() : 0;
  if (number == 0) {
    return 0;
  }
  aBudget.mBytes += sizeof(place) + place.Bytes();
  mPlaces.InsertOrUpdate(place, number);
  mNews.mPlaces.AppendElement(std::make_pair(number, std::move(place)));
  return number;
}

ToldOnce::News ToldOnce::Take() {
  // Each read and each cut has a number of its own, so a page that goes on has
  // ever more of them. A step that is told a second time does no harm.
  if (mSteps.Count() > kStepsOfTexts) {
    mSteps.Clear();
    mRunsOfSteps.Clear();
    mLastForgotten = NewNumber();
    mLastTexts = {};
  }
  return std::exchange(mNews, News());
}

// By the numbers of the steps.
Maybe<PlaceInText> InNumbers(const Maybe<WayOfText::Place>& aPlace,
                             const nsTArray<uint32_t>& aNumbers) {
  return aPlace.map([&](const WayOfText::Place& aFrom) {
    return PlaceInText{aNumbers[aFrom.mStep], aFrom.mBegin, aFrom.mEnd};
  });
}

// That of its run, if it has only one and no other step has the number.
uint32_t ToldOnce::NewNumberOf(const WayOfText::Step& aStep) {
  const uint32_t run = aStep.LastRun();
  return !aStep.HasSeveralRuns() && run > mLastForgotten &&
                 mRunsOfSteps.EnsureInserted(run)
             ? run
             : NewNumber();
}

bool ToldOnce::AddWay(const WayOfText& aWay, nsTArray<uint32_t>& aNumbers,
                      Room& aRoom) {
  // The steps before one mostly stand behind it, so there is little to put off.
  AutoTArray<uint32_t, 16> ahead;
  for (uint32_t i = aNumbers.Length(); i-- > 0;) {
    ahead.AppendElement(i);
    while (!ahead.IsEmpty()) {
      const uint32_t index = ahead.LastElement();
      const nsTArray<uint32_t>& after = aWay.Steps()[index].After();
      const auto missing = std::find_if(
          after.begin(), after.end(),
          [&](uint32_t aBefore) { return aNumbers[aBefore] == 0; });
      if (missing != after.end()) {
        ahead.AppendElement(*missing);
        continue;
      }
      if (aNumbers[index] == 0 && !AddStep(aWay, index, aNumbers, aRoom)) {
        return false;
      }
      ahead.RemoveLastElement();
    }
  }
  return true;
}

bool ToldOnce::AddStep(const WayOfText& aWay, uint32_t aIndex,
                       nsTArray<uint32_t>& aNumbers, Room& aRoom) {
  const WayOfText::Step& told = aWay.Steps()[aIndex];
  StepOfText step;
  uint64_t hash = told.HashOfRuns() + told.IsAfterGap() + 2 * told.Repeats();
  for (const uint32_t before : told.After()) {
    step.mAfter.AppendElement(aNumbers[before]);
    hash = MixBits(hash) + aNumbers[before];
  }
  if (const Maybe<uint32_t> known = mSteps.MaybeGet(hash)) {
    aNumbers[aIndex] = *known;
    return true;
  }
  step.mPlace = aRoom.mSteps.Take(aRoom.mSeconds)
                    ? NumberOfPlace(told.Operation().location(), aRoom.mPlaces)
                    : 0;
  const uint32_t number = step.mPlace != 0 ? NewNumberOf(told) : 0;
  if (number == 0) {
    return false;
  }
  step.mOperation = told.Operation().name();
  step.mArguments = told.Names();
  step.mIsAfterGap = told.IsAfterGap();
  step.mRepeats = told.Repeats();
  step.mFrom = InNumbers(aWay.FromOf(aIndex), aNumbers);
  if (number != told.LastRun()) {
    step.mFirstRun = told.FirstRun();
    step.mLastRun = told.LastRun();
  }
  aRoom.mSteps.mBytes += step.Bytes();
  aNumbers[aIndex] = number;
  mSteps.InsertOrUpdate(hash, number);
  mNews.mSteps.AppendElement(std::make_pair(number, std::move(step)));
  return true;
}

ToldOnce::KnownText ToldOnce::KnownTextOf(const StringTaint& aTaint,
                                          uint32_t aLength) {
  KnownText text;
  text.mLength = aLength;
  text.mLastStep = aTaint.numberOfLastStep();
  for (const TaintRange& range : aTaint) {
    // A node that is gone can leave its address to another one, but not to one
    // of the same step.
    const TaintNode* head = range.flow().head();
    text.mFlows = AddToHash(text.mFlows, head,
                            head ? head->operation().number() : 0);
    text.mRanges++;
  }
  return text;
}

std::pair<OriginOfText, bool> ToldOnce::AddSteps(const StringTaint& aTaint,
                                                 uint32_t aLength,
                                                 uint32_t aSeconds,
                                                 RoomOfSteps& aSteps,
                                                 OwnBudget& aPlaces) {
  if (!aTaint.hasTaint()) {
    return {OriginOfText(), true};
  }
  const KnownText text = KnownTextOf(aTaint, aLength);
  for (const auto& [known, origin] : mLastTexts) {
    if (known == text) {
      return {origin, true};
    }
  }
  const WayOfText way(aTaint, aLength, text.mLastStep, [&](size_t aLooked) {
    return aLooked < kLooksOfText ||
           aSteps.mMoreLooks.Take(aSeconds, kMoreLooks, kMoreLooksPerSecond);
  });
  AutoTArray<uint32_t, 16> numbers;
  numbers.SetLength(way.Steps().Length());
  std::fill(numbers.begin(), numbers.end(), 0);
  Room room{aSeconds, aSteps, aPlaces};
  const bool isWhole = AddWay(way, numbers, room);
  // The first step is the last one of the text, unless that ran elsewhere.
  OriginOfText origin{text.mLastStep};
  if (text.mLastStep != 0 && !numbers.IsEmpty() && numbers[0] != 0) {
    origin.mLastStep = numbers[0];
    origin.mFrom = InNumbers(way.From(), numbers);
    for (const uint32_t top : way.Tops()) {
      if (top != 0) {
        origin.mBeside.AppendElement(top == WayOfText::kNone ? 0
                                                             : numbers[top]);
      }
    }
  }
  if (isWhole) {
    mLastTexts[mNextText++ % mLastTexts.size()] = {text, origin};
  }
  return {origin, isWhole && way.IsWhole()};
}

uint32_t ToldOnce::NumberOfFrame(const JS::InputReadCaller& aFrame,
                                 OwnBudget& aBudget) {
  const Site site{aFrame.site.sourceId, aFrame.site.sourceStart,
                  aFrame.site.pcOffset, aFrame.functionHash};
  // One of wasm has no source of its own.
  if (site.mSourceId == 0) {
    return NumberOfPlace(aFrame.location(), aBudget);
  }
  if (const Maybe<uint32_t> known = mSites.MaybeGet(site)) {
    return *known;
  }
  const uint32_t number = NumberOfPlace(aFrame.location(), aBudget);
  // Code that is made anew again and again has a new site each time.
  if (number != 0 && mSites.Count() < kStacks) {
    mSites.InsertOrUpdate(site, number);
  }
  return number;
}

CallersOfRead ToldOnce::Find(JSContext* aCx, const InputRead& aRead,
                             bool aWithOutermost, OwnBudget& aBudget) {
  Stack stack;
  size_t length = 0;
  bool hasRoom = true;
  JS::ForEachInputReadCaller(
      aCx, kCallers, aWithOutermost, [&](const JS::InputReadCaller& aFrame) {
        if (hasRoom) {
          const uint32_t place = NumberOfFrame(aFrame, aBudget);
          stack.mPlaces[length++] = place;
          hasRoom = place != 0;
        }
      });
  CallersOfRead callers;
  if (const TaintLocation* site = hasRoom ? OriginSiteOf(aRead) : nullptr) {
    callers.mOriginSite = NumberOfPlace(*site, aBudget);
    hasRoom = callers.mOriginSite != 0;
  }
  if (!hasRoom) {
    return CallersOfRead();
  }
  callers.mStack = mStacks.MaybeGet(stack).valueOr(0);
  if (callers.mStack == 0) {
    callers.mStack = aBudget.HasRoom() ? NewNumber() : 0;
    if (callers.mStack == 0) {
      return CallersOfRead();
    }
    aBudget.Take(sizeof(stack));
    mStacks.InsertOrUpdate(stack, callers.mStack);
    mNews.mStacks.AppendElement(std::make_pair(callers.mStack, stack));
  }
  return callers;
}

// The callers that are told of one name at one place.
struct KnownCallers {
  bool mWithOutermost = false;
  nsTArray<CallersOfRead> mTold;
  // Of the last stacks that led to one of these. A stack among them needs no
  // walk through its frames.
  std::array<HashNumber, kKnownStacks> mHashes = {};
  size_t mNextHash = 0;
  // Whether there were others than the ones that are told. Then no more stacks
  // are looked at.
  bool mIsFull = false;
  // Of a check of a sender: the last read of a source when it was looked at,
  // and how often since.
  uint32_t mSourceRead = 0;
  uint32_t mChecks = 0;

  bool HasHash(HashNumber aHash) const {
    return std::find(mHashes.begin(), mHashes.end(), aHash) != mHashes.end();
  }
  void AddHash(HashNumber aHash) {
    mHashes[mNextHash++ % kKnownStacks] = aHash;
  }
};

// Who can supply a name that is asked on an object, beside its prototypes.
struct Suppliers {
  bool mElements = false;
  bool mFrames = false;

  static Suppliers Of(JSObject* aObject) {
    JS::Rooted<JSObject*> object(
        RootingCx(),
        js::UncheckedUnwrap(aObject, /* stopAtWindowProxy = */ false));
    if (js::IsWindow(object) || IS_INSTANCE_OF(HTMLDocument, object)) {
      return {true, true};
    }
    return {IS_INSTANCE_OF(HTMLFormElement, object) ||
                IS_INSTANCE_OF(HTMLCollection, object) ||
                IS_INSTANCE_OF(HTMLAllCollection, object),
            false};
  }
};

// Whether elements are asked for a name of an object before its own names are
// ([LegacyOverrideBuiltIns]).
bool IsAnsweredByElements(JSObject* aObject) {
  JS::Rooted<JSObject*> object(RootingCx(), aObject);
  return IS_INSTANCE_OF(HTMLDocument, object) ||
         IS_INSTANCE_OF(HTMLFormElement, object);
}

// The names of a place, or the places of a name, of which only the first ones
// have a record.
struct LimitedGroup {
  double mSeq = 0;
  uint32_t mRecords = 0;
  // Those without a record, by their hashes.
  nsTHashSet<nsUint32HashKey> mOthers;
  bool mGrew = false;
};

}  // namespace

// One record, as an __inputreport event carries it.
struct InputReportRecord {
  uint64_t mSeq = 0;
  InputReportKind mKind = InputReportKind::Read;
  const char* mSource = nullptr;
  const char* mOperation = nullptr;
  bool mHasKey = false;
  nsString mKey;
  bool mKeyCut = false;
  bool mHasNames = false;
  nsTArray<nsString> mNames;
  bool mNamesCut = false;
  bool mHasFrame = false;
  nsString mFrameName;
  nsString mFrameSrc;
  bool mIsOfLaterTask = false;
  bool mPresent = false;
  // Whether a search looked only at a part of the text, from |mPosition| on.
  bool mIsOfPart = false;
  uint32_t mPosition = 0;
  uint64_t mMarkId = 0;
  const char* mVia = nullptr;
  bool mInputNames = false;
  bool mHasFlags = false;
  nsCString mFlags;
  const char* mNeedleType = nullptr;
  nsString mError;
  nsString mTable;
  uint32_t mNamesTotal = 0;
  Maybe<uint32_t> mCount;
  Maybe<bool> mValueMatch;
  nsTArray<nsCString> mTaintSources;
  bool mHasExcerpt = false;
  nsString mExcerpt;
  uint32_t mExcerptBegin = 0;
  // As with |mMessageOrigins|, Bytes() leaves both of these out.
  OriginOfText mTextOrigin;
  // Who sent the messages that the input came with. It never pushes a record
  // out, so Bytes() leaves it out.
  nsTArray<nsString> mMessageOrigins;
  // Of a comparison of two inputs, about the other one.
  nsTArray<nsCString> mOtherSources;
  bool mHasOtherExcerpt = false;
  nsString mOtherExcerpt;
  uint32_t mOtherExcerptBegin = 0;
  OriginOfText mOtherTextOrigin;
  CodePlace mSite;
  JS::InputReadTier mTier = JS::InputReadTier::Interpreter;
  // They never push a record out, so Bytes() leaves them out.
  CallersOfRead mCallers;
  const char* mChannel = nullptr;
  nsString mOrigin;
  Maybe<bool> mTrusted;
  bool mHasInputUrl = false;
  nsString mInputUrl;
  // The script URL of the dedicated worker that made the record, if any.
  nsString mWorkerUrl;
  // Reflection records have no site, and say where the canary came back.
  bool mHasSite = true;
  const char* mWhere = nullptr;
  nsString mCanary;
  bool mCanaryCut = false;
  bool mUrlEcho = false;
  // Whether it draws from an OwnBudget.
  bool mHasOwnBudget = false;

  // Whether it is a check of the origin or the source of a message.
  bool mIsOfMessage = false;

  // Of a lookup of a name that others can supply. Bytes() leaves this out too,
  // so that the other records have as much room as before.
  struct NameLookup {
    Suppliers mSuppliers;
    const char* mAnsweredBy = nullptr;
    // The dictionary that the browser read out of options of the page.
    const char* mOptions = nullptr;
  };
  NameLookup mNameLookup;
  bool IsNameLookup() const {
    return mKind == InputReportKind::UndefinedLookup ||
           mKind == InputReportKind::Clobbering;
  }

  // Whether it has another input in place of a key.
  bool IsOfTwoInputs() const { return !mHasKey && !mOtherSources.IsEmpty(); }
  // Whether further reads at its place tell their callers too: pages read their
  // parameters through one function. A check of who sent a message is of the
  // listener that asked for it. And some pages search their whole address for a
  // name, as in search.indexOf(name + "=").
  bool HasOtherCallers() const {
    return mIsOfMessage ||
           (mHasKey && (mKind == InputReportKind::Read || IsSearchForPair()));
  }
  bool IsSearchForPair() const {
    return mKind == InputReportKind::Compare && mKey.Length() > 1 &&
           mKey.FindChar('=') != kNotFound &&
           (!strcmp(mSource, "string") || !strcmp(mSource, "RegExp"));
  }

  size_t Bytes() const {
    size_t bytes =
        sizeof(*this) - sizeof(mCallers) - sizeof(mNameLookup) -
        sizeof(mMessageOrigins) - sizeof(mTextOrigin) -
        sizeof(mOtherTextOrigin) + mSite.Bytes() +
        2 * (mKey.Length() + mExcerpt.Length() + mOrigin.Length() +
             mInputUrl.Length() + mWorkerUrl.Length() + mCanary.Length() +
             mError.Length() + mTable.Length() + mOtherExcerpt.Length() +
             mFrameName.Length() + mFrameSrc.Length()) +
        mFlags.Length();
    for (const nsString& name : mNames) {
      bytes += kEntryOverhead + 2 * name.Length();
    }
    for (const auto* sources : {&mTaintSources, &mOtherSources}) {
      for (const nsCString& source : *sources) {
        bytes += kEntryOverhead + source.Length();
      }
    }
    return bytes;
  }
};

// The reads of one key at one place.
struct ReadPlace {
  struct Value {
    HashNumber mHash = 0;
    double mSeq = 0;
    uint32_t mReads = 1;
    bool mGrew = false;
    // |mHash| without who sent it.
    HashNumber mUnsent = 0;
  };
  // The values with a record.
  nsTArray<Value> mValues;
  // The reads that found another value.
  uint32_t mOtherReads = 0;
  bool mOthersGrew = false;
  // Whether the place is among the buffer's grown ones.
  bool mGrew = false;
  // Of a read of a name.
  UniquePtr<KnownCallers> mCallers;
  // For how many more values there is room, as of a time.
  struct Room {
    uint32_t mLeft = kValuesAtOnce;
    TimeStamp mTime = TimeStamp::Now();

    bool IsLeft() {
      const auto seconds = uint32_t((TimeStamp::Now() - mTime).ToSeconds());
      mTime += TimeDuration::FromSeconds(seconds);
      mLeft = std::min(kValuesAtOnce, mLeft + seconds);
      return mLeft > 0;
    }
    void Take() {
      if (IsLeft()) {
        mLeft--;
      }
    }
  };
  Room mRoomForValues;
  // The same from further senders takes no room from what none has sent yet.
  Room mRoomForSenders;
  RoomInTime mTimes{kTimesAtOnce};

  // |aUnsent| is there for a value that came with a message.
  bool IsOfFurtherSender(const Maybe<HashNumber>& aUnsent) const {
    return aUnsent && std::any_of(mValues.begin(), mValues.end(),
                                  [&](const Value& aValue) {
                                    return aValue.mUnsent == *aUnsent;
                                  });
  }
  Room& RoomFor(bool aIsOfFurtherSender) {
    return aIsOfFurtherSender ? mRoomForSenders : mRoomForValues;
  }
};

// What tells the places apart at which the engine looks a text up, compares it or
// reads a name of an object. |mKey| stands for the table, the needle or the name.
struct RecentPlace {
  const char* mSource = nullptr;
  const char* mOperation = nullptr;
  uint32_t mSourceId = 0;
  uint32_t mSourceStart = 0;
  uint32_t mPcOffset = 0;
  uint32_t mInputMask = 0;
  uint32_t mOtherMask = 0;
  HashNumber mKey = 0;
  bool mPresent = false;
  bool mIsOfPart = false;

  bool operator==(const RecentPlace&) const = default;
};

size_t RecentIndex(const RecentPlace& aPlace, size_t aSize) {
  return HashGeneric(aPlace.mSourceStart, aPlace.mPcOffset, aPlace.mKey,
                     aPlace.mInputMask, aPlace.mOtherMask, aPlace.mPresent,
                     aPlace.mIsOfPart) %
         aSize;
}

// The last of these places, with what the document has for each. A busy page
// reads at hundreds of places in turn. With room for one place in a set, two
// that share it would put each other out at each read.
class RecentPlaces {
 public:
  // What was noted for |aPlace|, or null.
  ReadPlace* Find(const RecentPlace& aPlace) {
    Set& set = SetOf(aPlace);
    const auto entry = EntryOf(set, aPlace);
    if (entry == set.end()) {
      return nullptr;
    }
    std::rotate(set.begin(), entry, entry + 1);
    return set.front().second;
  }

  // The place of its set that was read the longest ago goes for it.
  void Note(const RecentPlace& aPlace, ReadPlace* aReads) {
    Set& set = SetOf(aPlace);
    auto entry = EntryOf(set, aPlace);
    if (entry == set.end()) {
      entry--;
    }
    *entry = {aPlace, aReads};
    std::rotate(set.begin(), entry, entry + 1);
  }

 private:
  using Entry = std::pair<RecentPlace, ReadPlace*>;
  // The last read one is the first.
  using Set = std::array<Entry, 4>;

  static Set::iterator EntryOf(Set& aSet, const RecentPlace& aPlace) {
    return std::find_if(
        aSet.begin(), aSet.end(),
        [&aPlace](const Entry& aEntry) { return aEntry.first == aPlace; });
  }
  Set& SetOf(const RecentPlace& aPlace) {
    return mSets[RecentIndex(aPlace, mSets.size())];
  }

  std::array<Set, 64> mSets;
};

// What tells the needle of a comparison apart: its place, the input and itself.
struct Needle {
  nsAutoCString mSite;
  HashNumber mInput = 0;
  // Of the sources of the input alone.
  HashNumber mSources = 0;
  HashNumber mHash = 0;
  bool mMatched = false;
  uint32_t mCap = 0;
};

// The needles of a place that compares.
struct ComparePlace {
  // Of one input, or behind the first kMaxInputsPerCompareSite of all further ones
  // with the same sources. So a place that sees a new text of one source at each
  // call still tells what the inputs of another one are compared with.
  struct Input {
    HashNumber mHash = 0;
    // Its first record.
    double mSeq = 0;
    nsTHashSet<nsUint32HashKey> mNeedles;
    // How many of them matched when there was no other room.
    uint32_t mFurtherMatches = 0;
    // The comparisons that have no record.
    uint32_t mLeftOut = 0;
    bool mGrew = false;
  };
  nsTArray<Input> mInputs;
  uint32_t mNeedles = 0;
  bool mGrew = false;

  static bool IsShared(size_t aIndex) {
    return aIndex >= kMaxInputsPerCompareSite;
  }

  // The index of the entry for an input, or nothing before its first record.
  Maybe<size_t> Find(const Needle& aNeedle) const {
    for (size_t i = 0; i < mInputs.Length(); i++) {
      if (mInputs[i].mHash ==
          (IsShared(i) ? aNeedle.mSources : aNeedle.mInput)) {
        return Some(i);
      }
    }
    return Nothing();
  }
};

// The entry of an input at a place that has one.
struct InputEntry {
  ComparePlace* mPlace = nullptr;
  size_t mIndex = 0;

  explicit operator bool() const { return mPlace != nullptr; }
  ComparePlace::Input* operator->() const { return &mPlace->mInputs[mIndex]; }
};

// Pairs of a record's sequence number and a number of reads.
using ReadCounts = nsTArray<std::pair<double, uint32_t>>;

// Of the text of a read, and of the one that it was compared with.
struct OriginsOfRead {
  OriginOfText mText;
  OriginOfText mOther;
};

// A repeat of the record |mSeq|: when it was, the step that its value came out
// of, which can be another text that is equal, or 0, and the number of its
// callers, or 0.
struct RepeatTime {
  double mSeq;
  double mWhen;
  OriginOfText mOrigin;
  uint32_t mStack;
};

struct GrownCounts {
  ReadCounts mCounts;
  nsTArray<RepeatTime> mTimes;
  // By the first record of a place, the reads of values without a record.
  ReadCounts mOthers;
  // By the first record of an input at a place, the comparisons with needles
  // without a record.
  ReadCounts mOtherKeys;
  // By the first record of an entry that further inputs share, theirs.
  ReadCounts mOtherInputs;
  // By the first record of a place, its further names, and by the first record
  // of a name, its further places, of which no record tells.
  ReadCounts mOtherNames;
  ReadCounts mOtherPlaces;
  // By the first record of a name at a place, callers that no record tells.
  nsTArray<std::pair<double, CallersOfRead>> mOtherCallers;
  ToldOnce::News mStacks;
};

class InputReportBuffer final {
 public:
  explicit InputReportBuffer(nsIGlobalObject* aGlobal)
      : mGlobal(aGlobal),
        mDoc(double(RandomUint64OrDie() & ((uint64_t(1) << 53) - 1))) {}

  // The id as a decimal string.
  nsAutoString DocId() const {
    nsAutoString id;
    id.AppendInt(uint64_t(mDoc));
    return id;
  }

  // aLocation is the site's location and aCallers its callers when they were
  // taken earlier, else they are computed from aCx.
  void Add(JSContext* aCx, const InputRead& aRead,
           const JS::InputReadSite& aSite, const nsAString* aInputUrl,
           const TaintLocation* aLocation = nullptr,
           const CallersOfRead* aCallers = nullptr);
  // Counts a lookup, a comparison or a read of a name whose place is among the
  // last ones. Returns false, with nothing counted, for one that Add() has to
  // take.
  bool CountRecent(JSContext* aCx, const JS::InputRecord& aRecord,
                   const InputRead& aRead, const JS::InputReadSite& aSite);
  bool CountAtFullPlace(const JS::InputRecord& aCompare,
                        const JS::InputReadSite& aSite);
  // Counts a comparison of windows that came with the same answer before.
  bool CountRepeatedCheck(JSContext* aCx, const RecentPlace& aCheck,
                          const nsString& aFrameName,
                          const nsString& aFrameSrc);
  // Whether a lookup of a name with this hash came before.
  bool KnowsNameLookup(uint64_t aHash) const {
    return !mKnownLookups.IsEmpty() &&
           mKnownLookups[aHash % kKnownLookups] == aHash;
  }
  void NoteNameLookup(uint64_t aHash) {
    mKnownLookups.EnsureLengthAtLeast(kKnownLookups);
    mKnownLookups[aHash % kKnownLookups] = aHash;
  }
  void AddNameLookup(JSContext* aCx, const JS::NameLookup& aLookup,
                     Suppliers aSuppliers, const char* aOptions);
  void AddReflection(const ReflectionRecord& aReflection, uint32_t aCount);
  void AddReflectionDrops(const ReflectionDrops& aDrops);
  void AddStoredInputDrops(uint32_t aValues);
  void AddFromWorker(nsTArray<InputReportRecord>&& aRecords,
                     ToldOnce::News&& aStacks, const nsAString& aWorkerUrl,
                     const Dropped& aDropped);
  void AddZoneDrops(uint32_t aMarks, uint32_t aFullNames);
  void NoteZoneMarkDrops(JS::Zone* aZone);
  // Returns whether no other source was read in this task.
  bool NoteSender(uint64_t aWindow);
  void EndTaskOfSenders();
  bool HasSenders() const { return !mSenders.IsEmpty(); }
  // Of two windows that code compared, the one that is the sender of a message,
  // or nothing when none is.
  struct FoundSender {
    bool mIsSecond;
    // Whether the source of its message was read in this task.
    bool mIsOfThisTask;
  };
  Maybe<FoundSender> FindSender(uint64_t aFirst, uint64_t aSecond) const;
  CallersOfRead FindCallers(JSContext* aCx, const InputRead& aRead,
                            bool aWithOutermost) {
    return mStacks.Find(aCx, aRead, aWithOutermost, mCallerStacks);
  }
  MOZ_CAN_RUN_SCRIPT void Flush();

 private:
  enum class Admission : uint8_t {
    Enumerate,
    Keyless,
    Distinct,
    Repeat,
    CompareRepeat,
    Own
  };
  Maybe<Admission> Admit(const InputReportRecord& aRecord,
                         const nsCString& aDistinctKey, bool aKeyless);
  Maybe<Admission> AdmitLookup(uint32_t aTable, const nsCString& aSite);
  Maybe<Admission> AdmitCompare(OwnBudget& aBudget, const Needle& aNeedle);
  Nothing Drop(uint32_t& aCounter);
  bool IsNewNeedle(const Needle& aNeedle) const;
  InputEntry EntryOf(const Needle& aNeedle) const;
  bool LeavesNeedleOut(const Needle& aNeedle);
  void LeaveOut(const InputEntry& aInput);
  void NoteNeedle(const Needle& aNeedle, uint64_t aSeq);
  void NoteListener(JSContext* aCx, ReadPlace& aPlace);
  const ReadPlace::Value* CountKnownValue(ReadPlace& aPlace, HashNumber aValue,
                                          uint32_t aReads);
  void CountOtherValue(ReadPlace& aPlace, uint32_t aReads);
  void NoteGrown(ReadPlace& aPlace);
  OriginsOfRead NoteSteps(const InputRead& aRead);
  Maybe<CallersOfRead> NoteTime(JSContext* aCx, const InputRead& aRead,
                                const CallersOfRead* aCallers,
                                ReadPlace& aPlace,
                                const ReadPlace::Value& aValue);
  bool TakeTime(ReadPlace& aPlace);
  CallersOfRead AddTime(JSContext* aCx, const InputRead& aRead,
                        const CallersOfRead* aCallers, const ReadPlace& aPlace,
                        const ReadPlace::Value& aValue);
  void NoteCallers(JSContext* aCx, const InputRead& aRead,
                   const CallersOfRead* aCallers, ReadPlace& aPlace,
                   bool aOfNameLookup = false);
  bool AdmitToGroup(JSContext* aCx, const JS::NameLookup& aLookup,
                    const nsCString& aPlace, const nsCString& aName,
                    uint64_t aSeq);
  static bool TakeRoom(LimitedGroup& aGroup, uint32_t aMax, uint64_t aSeq);
  std::pair<OwnBudget*, uint32_t*> BudgetOfNameLookup(
      const InputReportRecord& aRecord);
  std::pair<OwnBudget*, uint32_t*> BudgetOfWorkerRecord(
      const InputReportRecord& aRecord);
  OwnBudget& BudgetOfValue(bool aIsOfFurtherSender) {
    return aIsOfFurtherSender ? mFurtherSenders : mLaterValues;
  }
  // |aLaterValue| is the budget of a value at a place that has one, or null.
  OwnBudget* BudgetFor(const InputReportRecord& aRecord, OwnBudget* aLaterValue,
                       const Needle& aNeedle);
  GrownCounts TakeGrownCounts();
  void NoteFullPlace(const JS::InputRecord& aCompare,
                     const JS::InputReadSite& aSite, const InputEntry& aInput);
  void NoteRecent(const JS::InputRecord& aRecord,
                  const JS::InputReadSite& aSite, ReadPlace* aReads);
  void Count(Admission aAdmission, const char* aSource);
  void Store(InputReportRecord&& aRecord);
  nsTArray<InputReportRecord> TakePending();
  void ForgetPendingBytes();
  void QueueFlush();
  void RelayToParent();
  void WarnDroppedWithoutWindow(size_t aCount);
  void CountLostBatch(size_t aCount, bool aSubframe);
  MOZ_CAN_RUN_SCRIPT void Dispatch(nsGlobalWindowInner* aTarget,
                                   Document* aReaderDoc,
                                   const nsTArray<InputReportRecord>& aRecords,
                                   const GrownCounts& aGrown, bool aSubframe);

  nsIGlobalObject* mGlobal;
  double mDoc;

  nsTArray<InputReportRecord> mPending;
  nsClassHashtable<nsCStringHashKey, ReadPlace> mPlaces;
  nsTArray<ReadPlace*> mGrownPlaces;
  nsTArray<std::pair<double, CallersOfRead>> mOtherCallers;
  ToldOnce mStacks;
  // Repeats since the last event, and what is left of the room for them.
  nsTArray<RepeatTime> mTimes;
  RoomInTime mTimesLeft{kTimesOfDocument};
  // How old the document was in seconds when what the next event tells began.
  uint32_t mSeconds = 0;
  const TimeStamp mBegin = TimeStamp::Now();
  nsTHashSet<nsCStringHashKey> mDistinct;
  uint32_t mDistinctPerKind[uint8_t(InputReportKind::Throw) + 1] = {};
  uint32_t mRepeats = 0;
  uint32_t mCompareRepeats = 0;
  nsClassHashtable<nsCStringHashKey, ComparePlace> mComparePlaces;
  nsTArray<ComparePlace*> mGrownComparePlaces;
  // The last places that left comparisons of an input out. Two long lists make one
  // for each pair, and are counted here before their record is built.
  std::array<std::pair<RecentPlace, InputEntry>, 16> mFullPlaces;
  // The hashes of the tables of lookup records per site.
  nsTHashMap<nsCStringHashKey, nsTArray<uint32_t>> mLookupSiteTables;
  // The places of the last lookups, comparisons and reads of a name. A decoder
  // looks each character of a text up in one table, and finds its place here
  // without the strings of its key.
  RecentPlaces mRecentPlaces;
  // The last comparisons of windows, empty before the first one. A page that
  // looks for the sender among its frames makes one for each frame and message.
  struct RepeatedCheck {
    RecentPlace mCheck;
    // The attributes of the frame. While they are held here no other text can
    // have their buffers, so the same buffer is the same text, however long it
    // is.
    nsString mFrameName;
    nsString mFrameSrc;
    ReadPlace* mReads = nullptr;
    HashNumber mValue = 0;
  };
  nsTArray<RepeatedCheck> mRepeatedChecks;
  uint32_t mEnumerates = 0;
  // The windows, by their ids, whose messages had their source read, the last one
  // read at the end.
  struct Sender {
    uint64_t mWindow;
    bool mIsOfThisTask;
  };
  nsTArray<Sender> mSenders;
  // How often code read the source of a message.
  uint32_t mSourceReads = 0;
  nsTHashMap<nsCStringHashKey, uint32_t> mKeylessSites;
  nsTHashMap<nsUint64HashKey, uint32_t> mRepeatsPerObject;
  size_t mBytes = 0;
  OwnBudget mLaterValues;
  // The same values from further senders.
  OwnBudget mFurtherSenders;
  OwnBudget mLookups;
  OwnBudget mComparedInputs;
  // The needles of a place beyond those that one input can have.
  OwnBudget mFurtherNeedles;
  OwnBudget mCallerStacks{0, 0, kStacks, kStackBytes};
  RoomOfSteps mStepsOfTexts;
  // The lookups of names that others can supply, by place and name. Each of the
  // three kinds has room of its own: those that only Object.prototype could
  // answer, those that an element could answer, and those with an answer.
  nsClassHashtable<nsCStringHashKey, ReadPlace> mNameLookups;
  nsClassHashtable<nsCStringHashKey, LimitedGroup> mLimitedGroups;
  nsTArray<std::pair<LimitedGroup*, bool>> mGrownGroups;
  nsTArray<uint64_t> mKnownLookups;
  // Those without room, by the hashes of their place and name.
  nsTHashSet<nsUint32HashKey> mLeftOutLookups;
  OwnBudget mUndefinedLookups{0, 0, kNameLookupRecords, kNameLookupBytes};
  OwnBudget mSuppliedLookups{0, 0, kNameLookupRecords, kNameLookupBytes};
  OwnBudget mClobbering{0, 0, kNameLookupRecords, kNameLookupBytes};
  OwnBudget mNameLookupStacks{0, 0, kNameLookupStacks, kNameLookupStackBytes};
  Dropped mDropped;
  bool mDroppedChanged = false;
  bool mFlushQueued = false;
  bool mWarnedNoWindow = false;
};

namespace {

class InputReportFlushTask final : public MicroTaskRunnable {
 public:
  explicit InputReportFlushTask(nsIGlobalObject* aGlobal) : mGlobal(aGlobal) {}

  MOZ_CAN_RUN_SCRIPT void Run(AutoSlowOperation& aAso) override {
    FlushInputReports(mGlobal);
  }

 private:
  RefPtr<nsIGlobalObject> mGlobal;
};

bool IsWindowGlobal(nsIGlobalObject* aGlobal) {
  return aGlobal && aGlobal->GetAsInnerWindow();
}

}  // namespace

nsGlobalWindowInner* ParentCopyTarget(Document* aDoc) {
  nsIURI* uri = aDoc->GetDocumentURI();
  if (!uri || !(uri->SchemeIs("about") || uri->SchemeIs("data") ||
                uri->SchemeIs("javascript"))) {
    return nullptr;
  }
  nsPIDOMWindowOuter* outer = aDoc->GetWindow();
  if (!outer) {
    return nullptr;
  }
  nsPIDOMWindowOuter* parentOuter = outer->GetInProcessScriptableParentOrNull();
  if (!parentOuter) {
    return nullptr;
  }
  nsPIDOMWindowInner* parentInner = parentOuter->GetCurrentInnerWindow();
  Document* parentDoc = parentInner ? parentInner->GetExtantDoc() : nullptr;
  if (!parentDoc || !BasePrincipal::Cast(parentDoc->NodePrincipal())
                         ->FastSubsumes(aDoc->NodePrincipal())) {
    return nullptr;
  }
  return nsGlobalWindowInner::Cast(parentInner);
}

namespace {

bool DefineString(JSContext* aCx, JS::Handle<JSObject*> aObj, const char* aName,
                  const nsAString& aValue) {
  JS::Rooted<JSString*> str(
      aCx, JS_NewUCStringCopyN(aCx, aValue.BeginReading(), aValue.Length()));
  return str && JS_DefineProperty(aCx, aObj, aName, str, JSPROP_ENUMERATE);
}

bool DefineAscii(JSContext* aCx, JS::Handle<JSObject*> aObj, const char* aName,
                 const char* aValue) {
  JS::Rooted<JSString*> str(aCx, JS_NewStringCopyZ(aCx, aValue));
  return str && JS_DefineProperty(aCx, aObj, aName, str, JSPROP_ENUMERATE);
}

bool DefineNull(JSContext* aCx, JS::Handle<JSObject*> aObj, const char* aName) {
  return JS_DefineProperty(aCx, aObj, aName, JS::NullHandleValue,
                           JSPROP_ENUMERATE);
}

bool DefineStrings(JSContext* aCx, JS::Handle<JSObject*> aObj,
                   const char* aName, const nsTArray<nsString>& aValues) {
  JS::Rooted<JSObject*> array(aCx, JS::NewArrayObject(aCx, 0));
  if (!array) {
    return false;
  }
  for (uint32_t i = 0; i < aValues.Length(); i++) {
    JS::Rooted<JSString*> str(aCx,
                              JS_NewUCStringCopyN(aCx, aValues[i].BeginReading(),
                                                  aValues[i].Length()));
    if (!str || !JS_DefineElement(aCx, array, i, str, JSPROP_ENUMERATE)) {
      return false;
    }
  }
  return JS_DefineProperty(aCx, aObj, aName, array, JSPROP_ENUMERATE);
}

bool DefineAsciiStrings(JSContext* aCx, JS::Handle<JSObject*> aObj,
                        const char* aName, const nsTArray<nsCString>& aValues) {
  JS::Rooted<JSObject*> array(aCx, JS::NewArrayObject(aCx, 0));
  if (!array) {
    return false;
  }
  for (uint32_t i = 0; i < aValues.Length(); i++) {
    JS::Rooted<JSString*> str(aCx, JS_NewStringCopyN(aCx, aValues[i].get(),
                                                     aValues[i].Length()));
    if (!str || !JS_DefineElement(aCx, array, i, str, JSPROP_ENUMERATE)) {
      return false;
    }
  }
  return JS_DefineProperty(aCx, aObj, aName, array, JSPROP_ENUMERATE);
}

// Defines the counts as an array of [seq, reads].
bool DefineCounts(JSContext* aCx, JS::Handle<JSObject*> aObj, const char* aName,
                  const ReadCounts& aCounts) {
  JS::Rooted<JSObject*> array(aCx, JS::NewArrayObject(aCx, 0));
  if (!array) {
    return false;
  }
  for (uint32_t i = 0; i < aCounts.Length(); i++) {
    const auto& [seq, reads] = aCounts[i];
    JS::Rooted<JSObject*> pair(aCx, JS::NewArrayObject(aCx, 0));
    if (!pair || !JS_DefineElement(aCx, pair, 0, seq, JSPROP_ENUMERATE) ||
        !JS_DefineElement(aCx, pair, 1, reads, JSPROP_ENUMERATE) ||
        !JS_DefineElement(aCx, array, i, pair, JSPROP_ENUMERATE)) {
      return false;
    }
  }
  return JS_DefineProperty(aCx, aObj, aName, array, JSPROP_ENUMERATE);
}

// A number of the clock, or null in place of 0.
bool DefineNumberOrNull(JSContext* aCx, JS::Handle<JSObject*> aArray,
                        uint32_t aIndex, uint32_t aNumber) {
  JS::Rooted<JS::Value> value(
      aCx, aNumber != 0 ? JS::NumberValue(aNumber) : JS::NullValue());
  return JS_DefineElement(aCx, aArray, aIndex, value, JSPROP_ENUMERATE);
}

JSObject* PlaceInTextToJS(JSContext* aCx, const PlaceInText& aPlace) {
  JS::Rooted<JSObject*> array(aCx, JS::NewArrayObject(aCx, 0));
  const bool isDone =
      array &&
      JS_DefineElement(aCx, array, 0, aPlace.mStep, JSPROP_ENUMERATE) &&
      JS_DefineElement(aCx, array, 1, aPlace.mBegin, JSPROP_ENUMERATE) &&
      JS_DefineElement(aCx, array, 2, aPlace.mEnd, JSPROP_ENUMERATE);
  return isDone ? array.get() : nullptr;
}

bool DefineFrom(JSContext* aCx, JS::Handle<JSObject*> aObj, const char* aName,
                const Maybe<PlaceInText>& aFrom) {
  if (!aFrom) {
    return true;
  }
  JS::Rooted<JSObject*> from(aCx, PlaceInTextToJS(aCx, *aFrom));
  return from && JS_DefineProperty(aCx, aObj, aName, from, JSPROP_ENUMERATE);
}

JSObject* NumbersToJS(JSContext* aCx, const nsTArray<uint32_t>& aNumbers) {
  JS::Rooted<JSObject*> array(aCx, JS::NewArrayObject(aCx, 0));
  for (uint32_t i = 0; array && i < aNumbers.Length(); i++) {
    if (!DefineNumberOrNull(aCx, array, i, aNumbers[i])) {
      return nullptr;
    }
  }
  return array;
}

// The names of the fields that tell the origin of a text.
struct OriginFields {
  const char* mOf;
  const char* mFrom;
  const char* mBeside;
};

bool DefineOrigin(JSContext* aCx, JS::Handle<JSObject*> aObj,
                  const OriginFields& aFields, const OriginOfText& aOrigin) {
  if ((aOrigin.mLastStep != 0 &&
       !JS_DefineProperty(aCx, aObj, aFields.mOf, aOrigin.mLastStep,
                          JSPROP_ENUMERATE)) ||
      !DefineFrom(aCx, aObj, aFields.mFrom, aOrigin.mFrom)) {
    return false;
  }
  if (aOrigin.mBeside.IsEmpty()) {
    return true;
  }
  JS::Rooted<JSObject*> beside(aCx, NumbersToJS(aCx, aOrigin.mBeside));
  return beside && JS_DefineProperty(aCx, aObj, aFields.mBeside, beside,
                                     JSPROP_ENUMERATE);
}

// Behind the first four elements of a repeat, as far as it has them.
bool DefineOriginInArray(JSContext* aCx, JS::Handle<JSObject*> aTime,
                         const OriginOfText& aOrigin) {
  JS::Rooted<JSObject*> from(aCx);
  if (aOrigin.mFrom) {
    from = PlaceInTextToJS(aCx, *aOrigin.mFrom);
    if (!from) {
      return false;
    }
  }
  const bool isBeside = !aOrigin.mBeside.IsEmpty();
  if ((from || isBeside) &&
      !(from ? JS_DefineElement(aCx, aTime, 4, from, JSPROP_ENUMERATE)
             : JS_DefineElement(aCx, aTime, 4, JS::NullHandleValue,
                                JSPROP_ENUMERATE))) {
    return false;
  }
  if (!isBeside) {
    return true;
  }
  JS::Rooted<JSObject*> beside(aCx, NumbersToJS(aCx, aOrigin.mBeside));
  return beside && JS_DefineElement(aCx, aTime, 5, beside, JSPROP_ENUMERATE);
}

bool DefineTimes(JSContext* aCx, JS::Handle<JSObject*> aObj,
                 const nsTArray<RepeatTime>& aTimes) {
  JS::Rooted<JSObject*> array(aCx, JS::NewArrayObject(aCx, 0));
  if (!array) {
    return false;
  }
  for (uint32_t i = 0; i < aTimes.Length(); i++) {
    const auto& [seq, when, origin, stack] = aTimes[i];
    JS::Rooted<JSObject*> time(aCx, JS::NewArrayObject(aCx, 0));
    if (!time || !JS_DefineElement(aCx, time, 0, seq, JSPROP_ENUMERATE) ||
        !JS_DefineElement(aCx, time, 1, when, JSPROP_ENUMERATE) ||
        !DefineNumberOrNull(aCx, time, 2, origin.mLastStep) ||
        !DefineNumberOrNull(aCx, time, 3, stack) ||
        !JS_DefineElement(aCx, array, i, time, JSPROP_ENUMERATE)) {
      return false;
    }
    if (!DefineOriginInArray(aCx, time, origin)) {
      return false;
    }
  }
  return JS_DefineProperty(aCx, aObj, "times", array, JSPROP_ENUMERATE);
}

JSObject* PlaceToJS(JSContext* aCx, const CodePlace& aPlace) {
  JS::Rooted<JSObject*> place(aCx, NewNullProtoObject(aCx));
  const bool isDone =
      place && DefineString(aCx, place, "filename", aPlace.mFilename) &&
      JS_DefineProperty(aCx, place, "line", aPlace.mLine, JSPROP_ENUMERATE) &&
      JS_DefineProperty(aCx, place, "pos", aPlace.mPos, JSPROP_ENUMERATE) &&
      DefineString(aCx, place, "function", aPlace.mFunction) &&
      DefineString(aCx, place, "scripthash",
                   NS_ConvertASCIItoUTF16(aPlace.mScriptHash)) &&
      JS_DefineProperty(aCx, place, "scriptline", aPlace.mScriptLine,
                        JSPROP_ENUMERATE) &&
      (aPlace.mScriptColumn <= 1 ||
       JS_DefineProperty(aCx, place, "scriptcolumn", aPlace.mScriptColumn,
                         JSPROP_ENUMERATE));
  return isDone ? place.get() : nullptr;
}

JSObject* StackToJS(JSContext* aCx, const ToldOnce::Stack& aStack) {
  JS::Rooted<JSObject*> array(aCx, JS::NewArrayObject(aCx, 0));
  uint32_t length = 0;
  for (const uint32_t place : aStack.mPlaces) {
    if (!array || place == 0) {
      break;
    }
    if (!JS_DefineElement(aCx, array, length++, place, JSPROP_ENUMERATE)) {
      return nullptr;
    }
  }
  return array;
}

bool DefineRuns(JSContext* aCx, JS::Handle<JSObject*> aObj,
                const StepOfText& aStep) {
  JS::Rooted<JSObject*> runs(aCx, JS::NewArrayObject(aCx, 0));
  return runs &&
         JS_DefineElement(aCx, runs, 0, aStep.mFirstRun, JSPROP_ENUMERATE) &&
         JS_DefineElement(aCx, runs, 1, aStep.mLastRun, JSPROP_ENUMERATE) &&
         JS_DefineProperty(aCx, aObj, "runs", runs, JSPROP_ENUMERATE);
}

JSObject* StepToJS(JSContext* aCx, const StepOfText& aStep) {
  JS::Rooted<JSObject*> step(aCx, NewNullProtoObject(aCx));
  JS::Rooted<JSObject*> after(aCx, JS::NewArrayObject(aCx, 0));
  if (!step || !after ||
      !DefineAscii(aCx, step, "operation", aStep.mOperation.get()) ||
      !DefineStrings(aCx, step, "arguments", aStep.mArguments) ||
      !JS_DefineProperty(aCx, step, "place", aStep.mPlace, JSPROP_ENUMERATE)) {
    return nullptr;
  }
  for (uint32_t i = 0; i < aStep.mAfter.Length(); i++) {
    if (!JS_DefineElement(aCx, after, i, aStep.mAfter[i], JSPROP_ENUMERATE)) {
      return nullptr;
    }
  }
  const bool isDone =
      JS_DefineProperty(aCx, step, "after", after, JSPROP_ENUMERATE) &&
      (!aStep.mIsAfterGap || DefineBool(aCx, step, "gap", true)) &&
      (!aStep.mRepeats || DefineBool(aCx, step, "repeats", true)) &&
      (aStep.mLastRun == 0 || DefineRuns(aCx, step, aStep)) &&
      DefineFrom(aCx, step, "from", aStep.mFrom);
  return isDone ? step.get() : nullptr;
}

// Defines a list of [number, what it stands for].
template <typename T, typename ToJS>
bool DefineNumbered(JSContext* aCx, JS::Handle<JSObject*> aObj,
                    const char* aName,
                    const nsTArray<std::pair<uint32_t, T>>& aList, ToJS aToJS) {
  if (aList.IsEmpty()) {
    return true;
  }
  JS::Rooted<JSObject*> array(aCx, JS::NewArrayObject(aCx, 0));
  for (uint32_t i = 0; array && i < aList.Length(); i++) {
    JS::Rooted<JSObject*> what(aCx, aToJS(aCx, aList[i].second));
    JS::Rooted<JSObject*> pair(aCx, JS::NewArrayObject(aCx, 0));
    if (!what || !pair ||
        !JS_DefineElement(aCx, pair, 0, aList[i].first, JSPROP_ENUMERATE) ||
        !JS_DefineElement(aCx, pair, 1, what, JSPROP_ENUMERATE) ||
        !JS_DefineElement(aCx, array, i, pair, JSPROP_ENUMERATE)) {
      return false;
    }
  }
  return array && JS_DefineProperty(aCx, aObj, aName, array, JSPROP_ENUMERATE);
}

// Where the record was made, and from where.
bool DefineSite(JSContext* aCx, const InputReportRecord& aRecord,
                JS::Handle<JSObject*> aObj) {
  JS::Rooted<JSObject*> site(aCx, PlaceToJS(aCx, aRecord.mSite));
  if (!site || !JS_DefineProperty(aCx, aObj, "site", site, JSPROP_ENUMERATE) ||
      !DefineAscii(aCx, aObj, "tier", TierName(aRecord.mTier))) {
    return false;
  }
  const auto [stack, originSite] = aRecord.mCallers;
  return (stack == 0 ||
          JS_DefineProperty(aCx, aObj, "stack", stack, JSPROP_ENUMERATE)) &&
         (originSite == 0 || JS_DefineProperty(aCx, aObj, "origin_site",
                                               originSite, JSPROP_ENUMERATE));
}

// Defines the callers that no record tells as an array of [seq, stack], and of
// checks of an origin of [seq, stack, place that read the origin].
bool DefineOtherCallers(JSContext* aCx, JS::Handle<JSObject*> aObj,
                        const GrownCounts& aGrown) {
  JS::Rooted<JSObject*> array(aCx, JS::NewArrayObject(aCx, 0));
  for (uint32_t i = 0; array && i < aGrown.mOtherCallers.Length(); i++) {
    const auto& [seq, callers] = aGrown.mOtherCallers[i];
    JS::Rooted<JSObject*> entry(aCx, JS::NewArrayObject(aCx, 0));
    if (!entry || !JS_DefineElement(aCx, entry, 0, seq, JSPROP_ENUMERATE) ||
        !JS_DefineElement(aCx, entry, 1, callers.mStack, JSPROP_ENUMERATE) ||
        (callers.mOriginSite != 0 &&
         !JS_DefineElement(aCx, entry, 2, callers.mOriginSite,
                           JSPROP_ENUMERATE)) ||
        !JS_DefineElement(aCx, array, i, entry, JSPROP_ENUMERATE)) {
      return false;
    }
  }
  return array &&
         JS_DefineProperty(aCx, aObj, "other_callers", array, JSPROP_ENUMERATE);
}

// The frame that a sender was compared with.
bool DefineFrame(JSContext* aCx, JS::Handle<JSObject*> aObj,
                 const nsString& aName, const nsString& aSrc) {
  JS::Rooted<JSObject*> frame(aCx, NewNullProtoObject(aCx));
  return frame && DefineString(aCx, frame, "name", aName) &&
         DefineString(aCx, frame, "src", aSrc) &&
         JS_DefineProperty(aCx, aObj, "key_frame", frame, JSPROP_ENUMERATE);
}

// A lookup of a name that others can supply has no input, and none of the
// fields of one.
bool NameLookupToJS(JSContext* aCx, const InputReportRecord& aRecord,
                    int32_t aWorker, JS::MutableHandle<JSObject*> aOut) {
  const bool isUndefined = aRecord.mKind == InputReportKind::UndefinedLookup;
  nsTArray<nsCString> through;
  if (aRecord.mNameLookup.mSuppliers.mElements) {
    through.AppendElement("elements"_ns);
  }
  if (aRecord.mNameLookup.mSuppliers.mFrames) {
    through.AppendElement("frames"_ns);
  }
  if (isUndefined) {
    through.AppendElement("Object.prototype"_ns);
  }
  JS::Rooted<JSObject*> obj(aCx, NewNullProtoObject(aCx));
  if (!obj || !DefineAscii(aCx, obj, "kind", KindName(aRecord.mKind)) ||
      !DefineAscii(aCx, obj, "operation", aRecord.mOperation) ||
      (aRecord.mHasKey ? !DefineString(aCx, obj, "key", aRecord.mKey)
                       : !DefineNull(aCx, obj, "key")) ||
      (aRecord.mKeyCut && !DefineBool(aCx, obj, "key_cut", true)) ||
      !DefineString(aCx, obj, "table", aRecord.mTable) ||
      !DefineAsciiStrings(aCx, obj, "through", through) ||
      (aRecord.mNameLookup.mOptions &&
       !DefineAscii(aCx, obj, "options", aRecord.mNameLookup.mOptions))) {
    return false;
  }
  if (!isUndefined && (aRecord.mNameLookup.mAnsweredBy
                           ? !DefineAscii(aCx, obj, "answered_by",
                                          aRecord.mNameLookup.mAnsweredBy)
                           : !DefineNull(aCx, obj, "answered_by"))) {
    return false;
  }
  if (!DefineSite(aCx, aRecord, obj) ||
      (aWorker >= 0 &&
       !JS_DefineProperty(aCx, obj, "worker", aWorker, JSPROP_ENUMERATE)) ||
      !JS_DefineProperty(aCx, obj, "seq", double(aRecord.mSeq),
                         JSPROP_ENUMERATE)) {
    return false;
  }
  aOut.set(obj);
  return true;
}

bool RecordToJS(JSContext* aCx, const InputReportRecord& aRecord,
                int32_t aWorker, JS::MutableHandle<JSObject*> aOut) {
  if (aRecord.IsNameLookup()) {
    return NameLookupToJS(aCx, aRecord, aWorker, aOut);
  }
  JS::Rooted<JSObject*> obj(aCx, NewNullProtoObject(aCx));
  if (!obj || !DefineAscii(aCx, obj, "kind", KindName(aRecord.mKind)) ||
      !DefineAscii(aCx, obj, "source", aRecord.mSource) ||
      !DefineAscii(aCx, obj, "operation", aRecord.mOperation)) {
    return false;
  }
  if (aRecord.mHasKey ? !DefineString(aCx, obj, "key", aRecord.mKey)
                      : !DefineNull(aCx, obj, "key")) {
    return false;
  }
  if (aRecord.mKeyCut && !DefineBool(aCx, obj, "key_cut", true)) {
    return false;
  }
  if (aRecord.mHasFrame &&
      !DefineFrame(aCx, obj, aRecord.mFrameName, aRecord.mFrameSrc)) {
    return false;
  }
  if (aRecord.mIsOfLaterTask && !DefineBool(aCx, obj, "later_task", true)) {
    return false;
  }
  if (aRecord.mHasNames) {
    if (!DefineStrings(aCx, obj, "names", aRecord.mNames) ||
        (aRecord.mNamesCut && !DefineBool(aCx, obj, "names_cut", true))) {
      return false;
    }
  }
  if (!DefineBool(aCx, obj, "present", aRecord.mPresent) ||
      (aRecord.mIsOfPart &&
       !JS_DefineProperty(aCx, obj, "position", aRecord.mPosition,
                          JSPROP_ENUMERATE))) {
    return false;
  }
  if (aRecord.mKind == InputReportKind::Property &&
      (!JS_DefineProperty(aCx, obj, "mark", double(aRecord.mMarkId),
                          JSPROP_ENUMERATE) ||
       !DefineAscii(aCx, obj, "via", aRecord.mVia) ||
       !DefineBool(aCx, obj, "input_names", aRecord.mInputNames))) {
    return false;
  }
  if (aRecord.mHasFlags &&
      !DefineString(aCx, obj, "flags", NS_ConvertASCIItoUTF16(aRecord.mFlags))) {
    return false;
  }
  if (aRecord.mNeedleType &&
      !DefineAscii(aCx, obj, "needle_type", aRecord.mNeedleType)) {
    return false;
  }
  if (aRecord.mKind == InputReportKind::Throw &&
      !DefineString(aCx, obj, "error", aRecord.mError)) {
    return false;
  }
  if (aRecord.mKind == InputReportKind::Lookup &&
      (!DefineString(aCx, obj, "table", aRecord.mTable) ||
       !JS_DefineProperty(aCx, obj, "names_total", aRecord.mNamesTotal,
                          JSPROP_ENUMERATE))) {
    return false;
  }
  if (aRecord.mValueMatch &&
      !DefineBool(aCx, obj, "value_match", *aRecord.mValueMatch)) {
    return false;
  }
  if (aRecord.mCount && !JS_DefineProperty(aCx, obj, "count", *aRecord.mCount,
                                           JSPROP_ENUMERATE)) {
    return false;
  }
  if (!DefineAsciiStrings(aCx, obj, "taint_sources", aRecord.mTaintSources)) {
    return false;
  }
  if (!aRecord.mOtherSources.IsEmpty() &&
      !DefineAsciiStrings(aCx, obj, "other_sources", aRecord.mOtherSources)) {
    return false;
  }
  if (!aRecord.mMessageOrigins.IsEmpty() &&
      !DefineStrings(aCx, obj, "message_origins", aRecord.mMessageOrigins)) {
    return false;
  }
  if (aRecord.IsOfTwoInputs() &&
      ((aRecord.mHasOtherExcerpt
            ? !DefineString(aCx, obj, "other_excerpt", aRecord.mOtherExcerpt)
            : !DefineNull(aCx, obj, "other_excerpt")) ||
       (aRecord.mOtherExcerptBegin != 0 &&
        !JS_DefineProperty(aCx, obj, "other_excerpt_at",
                           aRecord.mOtherExcerptBegin, JSPROP_ENUMERATE)))) {
    return false;
  }
  if (aRecord.mHasExcerpt ? !DefineString(aCx, obj, "excerpt", aRecord.mExcerpt)
                          : !DefineNull(aCx, obj, "excerpt")) {
    return false;
  }
  if (aRecord.mExcerptBegin != 0 &&
      !JS_DefineProperty(aCx, obj, "excerpt_at", aRecord.mExcerptBegin,
                         JSPROP_ENUMERATE)) {
    return false;
  }
  if (!aRecord.mHasSite) {
    if (!DefineNull(aCx, obj, "site") || !DefineNull(aCx, obj, "tier") ||
        !DefineAscii(aCx, obj, "where", aRecord.mWhere) ||
        !DefineString(aCx, obj, "canary", aRecord.mCanary) ||
        (aRecord.mCanaryCut && !DefineBool(aCx, obj, "canary_cut", true)) ||
        (aRecord.mUrlEcho && !DefineBool(aCx, obj, "url_echo", true))) {
      return false;
    }
  } else if (!DefineSite(aCx, aRecord, obj)) {
    return false;
  }
  if (aRecord.mChannel) {
    if (!DefineAscii(aCx, obj, "channel", aRecord.mChannel) ||
        !DefineString(aCx, obj, "origin", aRecord.mOrigin) ||
        !DefineBool(aCx, obj, "trusted", aRecord.mTrusted.valueOr(false))) {
      return false;
    }
  }
  if (aRecord.mHasInputUrl &&
      !DefineString(aCx, obj, "input_url", aRecord.mInputUrl)) {
    return false;
  }
  if (aWorker >= 0 &&
      !JS_DefineProperty(aCx, obj, "worker", aWorker, JSPROP_ENUMERATE)) {
    return false;
  }
  if (!JS_DefineProperty(aCx, obj, "seq", double(aRecord.mSeq),
                         JSPROP_ENUMERATE) ||
      !DefineOrigin(aCx, obj, {"of", "from", "beside"}, aRecord.mTextOrigin) ||
      !DefineOrigin(aCx, obj, {"other_of", "other_from", "other_beside"},
                    aRecord.mOtherTextOrigin)) {
    return false;
  }
  aOut.set(obj);
  return true;
}

bool DroppedToJS(JSContext* aCx, const Dropped& aDropped,
                 JS::MutableHandle<JSObject*> aOut) {
  JS::Rooted<JSObject*> obj(aCx, NewNullProtoObject(aCx));
  if (!obj ||
      !JS_DefineProperty(aCx, obj, "excerpt", aDropped.mExcerpt,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "repeat", aDropped.mRepeat,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "object_repeat", aDropped.mObjectRepeat,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "keyless_site", aDropped.mKeylessSite,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "kind_budget", aDropped.mKindBudget,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "distinct_key", aDropped.mDistinctKey,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "bytes", aDropped.mBytes,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "dedup_table", aDropped.mDedupTable,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "zone_mark_cap", aDropped.mZoneMarkCap,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "compare_site_cap", aDropped.mCompareSiteCap,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "lookup_site_cap", aDropped.mLookupSiteCap,
                         JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "lookup_budget", aDropped.mLookupBudget,
                         JSPROP_ENUMERATE) ||
      (aDropped.mObjectNamesCap != 0 &&
       !JS_DefineProperty(aCx, obj, "object_names_cap",
                          aDropped.mObjectNamesCap, JSPROP_ENUMERATE)) ||
      (aDropped.mReflectionValues != 0 &&
       !JS_DefineProperty(aCx, obj, "reflection_values",
                          aDropped.mReflectionValues, JSPROP_ENUMERATE)) ||
      (aDropped.mComparedInputsBudget != 0 &&
       !JS_DefineProperty(aCx, obj, "compared_inputs_budget",
                          aDropped.mComparedInputsBudget, JSPROP_ENUMERATE)) ||
      (aDropped.mSenders != 0 &&
       !JS_DefineProperty(aCx, obj, "senders", aDropped.mSenders,
                          JSPROP_ENUMERATE)) ||
      (aDropped.mStoredInputs != 0 &&
       !JS_DefineProperty(aCx, obj, "stored_inputs", aDropped.mStoredInputs,
                          JSPROP_ENUMERATE)) ||
      (aDropped.mCallers != 0 &&
       !JS_DefineProperty(aCx, obj, "callers", aDropped.mCallers,
                          JSPROP_ENUMERATE)) ||
      (aDropped.mSteps != 0 &&
       !JS_DefineProperty(aCx, obj, "steps", aDropped.mSteps,
                          JSPROP_ENUMERATE)) ||
      (aDropped.mUndefinedLookups != 0 &&
       !JS_DefineProperty(aCx, obj, "undefined_property_lookups",
                          aDropped.mUndefinedLookups, JSPROP_ENUMERATE)) ||
      (aDropped.mUndefinedNamesCap != 0 &&
       !JS_DefineProperty(aCx, obj, "undefined_names_cap",
                          aDropped.mUndefinedNamesCap, JSPROP_ENUMERATE)) ||
      (aDropped.mUndefinedPlacesCap != 0 &&
       !JS_DefineProperty(aCx, obj, "undefined_places_cap",
                          aDropped.mUndefinedPlacesCap, JSPROP_ENUMERATE)) ||
      (aDropped.mClobbering != 0 &&
       !JS_DefineProperty(aCx, obj, "dom_clobbering_properties",
                          aDropped.mClobbering, JSPROP_ENUMERATE)) ||
      (aDropped.mClobberingPlacesCap != 0 &&
       !JS_DefineProperty(aCx, obj, "clobbering_places_cap",
                          aDropped.mClobberingPlacesCap, JSPROP_ENUMERATE)) ||
      (aDropped.mNameLookupCallers != 0 &&
       !JS_DefineProperty(aCx, obj, "name_lookup_callers",
                          aDropped.mNameLookupCallers, JSPROP_ENUMERATE)) ||
      !JS_DefineProperty(aCx, obj, "oom", aDropped.mOom, JSPROP_ENUMERATE) ||
      !JS_DefineProperty(aCx, obj, "no_window", aDropped.mNoWindow,
                         JSPROP_ENUMERATE)) {
    return false;
  }
  aOut.set(obj);
  return true;
}

void DocumentUrl(Document* aDoc, nsString& aOut) {
  aOut.Truncate();
  if (nsIURI* uri = aDoc ? aDoc->GetDocumentURI() : nullptr) {
    nsAutoCString spec;
    if (NS_SUCCEEDED(uri->GetSpec(spec))) {
      CopyUntaintedUTF8(spec, aOut);
    }
  }
}

// The top document's URL when its principal covers the reader's, else void.
void PageUrl(Document* aReaderDoc, nsString& aOut) {
  aOut.SetIsVoid(true);
  nsPIDOMWindowOuter* outer = aReaderDoc->GetWindow();
  nsPIDOMWindowOuter* topOuter =
      outer ? outer->GetInProcessScriptableTop() : nullptr;
  nsPIDOMWindowInner* topInner =
      topOuter ? topOuter->GetCurrentInnerWindow() : nullptr;
  Document* topDoc = topInner ? topInner->GetExtantDoc() : nullptr;
  if (topDoc && BasePrincipal::Cast(topDoc->NodePrincipal())
                    ->FastSubsumes(aReaderDoc->NodePrincipal())) {
    DocumentUrl(topDoc, aOut);
  }
}

uint32_t SourcesOfInput(const JS::InputRecord& aRecord) {
  return aRecord.taintSourceMask | aRecord.compareOnlySourceMask;
}

// Whether a record is of a comparison of two inputs, without a key.
bool IsOfTwoInputs(const JS::InputRecord& aRecord) {
  return aRecord.otherSourceMask != 0u && !aRecord.hasKey;
}

// Of what an input is compared with: the constant, or the text of the other one.
HashNumber HashOfNeedle(const JS::InputRecord& aCompare) {
  return IsOfTwoInputs(aCompare)
             ? aCompare.otherValueHash
             : HashString(aCompare.key,
                          std::min<size_t>(aCompare.keyLength, kKeyCut));
}

// Tells the values that one place reads apart: a text, of which a record has
// the start, a tag, the names of an enumeration, or none, and of a message
// also who sent it.
HashNumber HashOfValue(const InputRead& aRead, bool aWithSenders = true) {
  HashNumber hash =
      HashGeneric(aRead.mPresent, aRead.mPosition.isSome(),
                  aRead.mCount.valueOr(0), aRead.mValueHash.valueOr(0),
                  aRead.mTrusted.valueOr(false));
  auto addText = [&hash](const auto& aText) {
    hash = AddToHash(hash,
                     JS::HashInputText(aText.BeginReading(), aText.Length()));
  };
  if (aRead.mValue && !aRead.mValueHash) {
    addText(*aRead.mValue);
  } else if (aRead.mValueUTF8) {
    addText(*aRead.mValueUTF8);
  } else if (aRead.mValueTag) {
    addText(nsDependentCString(aRead.mValueTag));
  }
  if (aRead.mNames) {
    for (const nsString& name : *aRead.mNames) {
      addText(name);
    }
  }
  if (aRead.mNamesUTF8) {
    for (const nsCString& name : *aRead.mNamesUTF8) {
      addText(name);
    }
  }
  if (aRead.mOrigin) {
    addText(*aRead.mOrigin);
  }
  if (aWithSenders && aRead.mSenders != 0) {
    hash = AddToHash(hash, aRead.mSenders);
  }
  // Two inputs can have the same text, and the record names the sources of one.
  if (aRead.mCompare) {
    hash = AddToHash(hash, SourcesOfInput(*aRead.mCompare));
  }
  if (aRead.mFrameName) {
    addText(*aRead.mFrameName);
    addText(*aRead.mFrameSrc);
  }
  return hash;
}

// HashOfValue as if nobody had sent it, for a value that came with a message.
Maybe<HashNumber> HashWithoutSenders(const InputRead& aRead) {
  return aRead.mSenders != 0 ? Some(HashOfValue(aRead, false)) : Nothing();
}

uint32_t LastStepOf(const InputRead& aRead) {
  if (aRead.mLastStep != 0) {
    return aRead.mLastStep;
  }
  const StringTaint* taint = aRead.mTaint       ? aRead.mTaint
                             : aRead.mValue     ? &aRead.mValue->Taint()
                             : aRead.mValueUTF8 ? &aRead.mValueUTF8->Taint()
                                                : nullptr;
  return taint ? taint->numberOfLastStep() : 0;
}

// Adds the origin of the last message in |aFlow|, unless it is there.
void AddMessageOrigin(const TaintFlow& aFlow, nsTArray<nsString>& aOrigins) {
  constexpr size_t kMostOrigins = 4;
  for (const TaintNode& node : aFlow) {
    const TaintOperation& operation = node.operation();
    if (!operation.isSource() ||
        strcmp(operation.name(), "MessageEvent") != 0) {
      continue;
    }
    // One of a port has none.
    if (!operation.arguments().empty()) {
      const std::u16string& argument = operation.arguments()[0];
      nsString origin(argument.data(), argument.length());
      CutTo(origin, kFilenameCut);
      if (!origin.IsEmpty() && aOrigins.Length() < kMostOrigins &&
          !aOrigins.Contains(origin)) {
        aOrigins.AppendElement(std::move(origin));
      }
    }
    return;
  }
}

nsTArray<nsString> MessageOriginsOf(const InputRead& aRead) {
  nsTArray<nsString> origins;
  if (aRead.mSenders == 0) {
    return origins;
  }
  // An object that was sent on can have a flow of an earlier message.
  const TaintNode* ofObject =
      aRead.mObjectFlow ? aRead.mObjectFlow->head() : nullptr;
  if (ofObject && ofObject->sender() == aRead.mSenders) {
    AddMessageOrigin(*aRead.mObjectFlow, origins);
  }
  for (const StringTaint* taint : {aRead.mTaint, aRead.mOtherTaint}) {
    if (!taint) {
      continue;
    }
    uint8_t before = 0;
    for (const TaintRange& range : *taint) {
      const TaintNode* head = range.flow().head();
      const uint8_t sender = head ? head->sender() : 0;
      if (sender != 0 && sender != before) {
        AddMessageOrigin(range.flow(), origins);
        before = sender;
      }
    }
  }
  return origins;
}

HashNumber HashOfSources(const JS::InputRecord& aCompare) {
  return HashGeneric(SourcesOfInput(aCompare), aCompare.otherSourceMask);
}

// The text of an input tells it apart from others of its sources at a place, as a
// record shows no more of it. A name would be no help: the flow has none when a
// loop or a parser of the page reads the parameters, nor for a cookie or the
// fields of a message. Those of two inputs go by the sources alone, or two long
// lists would never fill a place.
HashNumber HashOfText(const JS::InputRecord& aCompare) {
  return IsOfTwoInputs(aCompare) ? 0 : aCompare.valueHash;
}

// Whether a text came out of a cookie.
template <typename T>
bool IsOfCookie(const T* aText) {
  return aText && (CollectAttackerSourceMask(aText->Taint()) &
                   kSecretAttackerSourceMask) != 0u;
}

// Whether a record is of a comparison or a lookup whose input carries no
// attacker source but cookie and storage ones.
bool IsCookieInput(const JS::InputRecord& aRecord) {
  return (aRecord.taintSourceMask & kSecretAttackerSourceMask) != 0u &&
         (aRecord.taintSourceMask & ~kCookieAndStorageSourceMask) == 0u;
}

bool AppendName(JSContext* aCx, JS::Handle<JS::PropertyKey> aId,
                InputReportRecord& aRecord) {
  nsAutoJSString text;
  if (!text.init(aCx, aId)) {
    return false;
  }
  nsString name;
  CopyUntainted(text, name);
  CutTo(name, kTableNameCut, &aRecord.mNamesCut);
  aRecord.mNames.AppendElement(std::move(name));
  return true;
}

// Copies what a lookup says of its table, as far as there is memory.
bool CopyTable(JSContext* aCx, const JS::InputTable& aTable,
               InputReportRecord& aRecord) {
  aRecord.mNamesTotal = aTable.total();
  aRecord.mHasNames = true;
  JS::Rooted<JSString*> constructor(aCx);
  JS::RootedVector<JS::PropertyKey> names(aCx);
  nsAutoJSString text;
  if (!aTable.describe(aCx, &constructor, &names) ||
      !text.init(aCx, constructor)) {
    return false;
  }
  CopyUntainted(text, aRecord.mTable);
  CutTo(aRecord.mTable, kTableNameCut);
  for (size_t i = 0; i < names.length(); i++) {
    if (!AppendName(aCx, names[i], aRecord)) {
      return false;
    }
  }
  return true;
}

}  // namespace

void InputReportBuffer::Add(JSContext* aCx, const InputRead& aRead,
                            const JS::InputReadSite& aSite,
                            const nsAString* aInputUrl,
                            const TaintLocation* aLocation,
                            const CallersOfRead* aCallers) {
  InputReportRecord record;
  record.mKind = aRead.mKind;
  record.mSource = aRead.mSource;
  record.mOperation = aRead.mOperation;
  record.mPresent = aRead.mPresent;
  record.mIsOfPart = aRead.mPosition.isSome();
  record.mPosition = aRead.mPosition.valueOr(0);
  record.mIsOfLaterTask = aRead.mIsOfLaterTask;
  record.mIsOfMessage =
      aRead.mKind == InputReportKind::Sender || OriginSiteOf(aRead);
  record.mMarkId = aRead.mMarkId;
  record.mVia = aRead.mVia;
  record.mInputNames = aRead.mInputNames;
  if (aRead.mKey) {
    record.mHasKey = true;
    CopyUntainted(*aRead.mKey, record.mKey);
  } else if (aRead.mKeyUTF8) {
    record.mHasKey = true;
    CopyUntaintedUTF8(*aRead.mKeyUTF8, record.mKey);
  }
  CutTo(record.mKey, kKeyCut, &record.mKeyCut);
  if (aRead.mFlags) {
    record.mHasFlags = true;
    record.mFlags.Assign(aRead.mFlags);
  }
  record.mNeedleType = aRead.mNeedleType;
  if (aRead.mError) {
    CopyUntaintedUTF8(*aRead.mError, record.mError);
    CutTo(record.mError, kKeyCut);
  }

  nsAutoCString distinctKey;
  // Each read makes these keys, and a format takes longer than all else in them.
  distinctKey.Append(KindName(record.mKind));
  distinctKey.Append('|');
  distinctKey.Append(record.mSource);
  distinctKey.Append(record.mHasKey ? "|1|" : "|0|");
  AppendUTF16toUTF8(record.mKey, distinctKey);
  if (aRead.mLookup) {
    distinctKey.AppendInt(aRead.mLookup->table->hash());
  }
  if (record.mKind == InputReportKind::Property ||
      record.mKind == InputReportKind::Compare ||
      record.mKind == InputReportKind::Lookup) {
    distinctKey.Append(record.mPresent ? "|1" : "|0");
  }
  if (record.mIsOfPart) {
    distinctKey.AppendLiteral("|part");
  }
  // So that a read of an object of the page never hides one of an attacker's.
  if (record.mInputNames) {
    distinctKey.AppendLiteral("|input names");
  }
  // So that a search through many frames never crowds out the one that matched.
  if (record.mKind == InputReportKind::Sender) {
    distinctKey.AppendPrintf("|%d|%s|%d", record.mPresent, aRead.mValueTag,
                             record.mIsOfLaterTask);
  }
  if (record.mHasFlags) {
    distinctKey.AppendPrintf("|%s", record.mFlags.get());
  }
  if (record.mNeedleType) {
    distinctKey.AppendPrintf("|%s", record.mNeedleType);
  }
  // Cookie inputs keep their own needles, so that they never fold or crowd
  // out the records of other inputs at a shared site.
  if (aRead.mCookieInput) {
    distinctKey.AppendLiteral("|cookie");
  }
  // So does the origin of a message. A helper of the page can compare other
  // inputs with the same text, whose callers check no sender.
  if (OriginSiteOf(aRead)) {
    distinctKey.AppendLiteral("|origin");
  }
  if (aRead.HasOtherInput()) {
    distinctKey.AppendPrintf("|%u", aRead.mCompare->otherValueHash);
    for (const nsCString& source : *aRead.mOtherSources) {
      distinctKey.AppendLiteral("|");
      distinctKey.Append(source);
    }
  }
  nsAutoCString dedupKey(distinctKey);
  dedupKey.Append('|');
  dedupKey.Append(record.mOperation);
  dedupKey.Append('|');
  dedupKey.AppendInt(aSite.sourceId);
  dedupKey.Append(':');
  dedupKey.AppendInt(aSite.sourceStart);
  dedupKey.Append(':');
  dedupKey.AppendInt(aSite.pcOffset);
  if (aSite.sourceId == 0 && aSite.filename) {
    dedupKey.AppendPrintf(":%s", aSite.filename);
  }
  if (StaticPrefs::tainting_input_report_tier_in_key()) {
    dedupKey.AppendPrintf("|%s", TierName(aSite.tier));
  }
  const HashNumber value = HashOfValue(aRead);
  const Maybe<HashNumber> unsent = HashWithoutSenders(aRead);
  ReadPlace* known = mPlaces.Get(dedupKey);
  if (known && aRead.mRepeats) {
    NoteRecent(*aRead.mRepeats, aSite, known);
  }
  if (known && aRead.mWindowCheck &&
      !StaticPrefs::tainting_input_report_tier_in_key()) {
    mRepeatedChecks.EnsureLengthAtLeast(kRepeatedChecks);
    mRepeatedChecks[RecentIndex(*aRead.mWindowCheck, kRepeatedChecks)] = {
        *aRead.mWindowCheck,
        aRead.mFrameName ? *aRead.mFrameName : EmptyString(),
        aRead.mFrameSrc ? *aRead.mFrameSrc : EmptyString(), known, value};
  }
  if (const ReadPlace::Value* told =
          known ? CountKnownValue(*known, value, 1) : nullptr) {
    const Maybe<CallersOfRead> found =
        NoteTime(aCx, aRead, aCallers, *known, *told);
    NoteCallers(aCx, aRead, found ? found.ptr() : aCallers, *known);
    return;
  }

  const bool isCompare = record.mKind == InputReportKind::Compare;
  bool keyless = !record.mHasKey && record.mKind == InputReportKind::Read;
  if (aRead.mOtherSources) {
    record.mOtherSources = aRead.mOtherSources->Clone();
  }
  // The site of a comparison or a lookup is the reading frame's pc, whatever
  // the tier.
  Needle needle;
  if (isCompare || aRead.mLookup) {
    needle.mSite.AppendPrintf("%u:%u:%u", aSite.sourceId, aSite.sourceStart,
                              aSite.pcOffset);
    if (aSite.sourceId == 0 && aSite.filename) {
      needle.mSite.AppendPrintf(":%s", aSite.filename);
    }
    if (aRead.mCookieInput) {
      needle.mSite.AppendLiteral("|cookie");
    }
  }
  if (isCompare) {
    needle.mSources = HashOfSources(*aRead.mCompare);
    needle.mInput = AddToHash(needle.mSources, HashOfText(*aRead.mCompare));
    needle.mHash = HashOfNeedle(*aRead.mCompare);
    needle.mMatched = record.mPresent;
    needle.mCap = strcmp(record.mSource, "Array") == 0
                      ? kMaxNeedlesPerArraySearch
                      : kMaxNeedlesPerInput;
  }

  // A later value is of a place that was admitted with its first. It needs room
  // there, unless it is the first of an input with this needle.
  const bool isLaterValue = known != nullptr;
  const bool isOfFurtherSender = known && known->IsOfFurtherSender(unsent);
  OwnBudget* own = BudgetFor(
      record, isLaterValue ? &BudgetOfValue(isOfFurtherSender) : nullptr,
      needle);
  const bool isNewNeedle = isCompare && IsNewNeedle(needle);
  if (known &&
      (mBytes > kByteCap / 2 || !own->HasRoom() ||
       (!isNewNeedle && !known->RoomFor(isOfFurtherSender).IsLeft()))) {
    const InputEntry input = isCompare ? EntryOf(needle) : InputEntry();
    if (input && ComparePlace::IsShared(input.mIndex)) {
      LeaveOut(input);
    } else {
      CountOtherValue(*known, 1);
      NoteCallers(aCx, aRead, aCallers, *known);
    }
    return;
  }
  if (isNewNeedle && LeavesNeedleOut(needle)) {
    NoteFullPlace(*aRead.mCompare, aSite, EntryOf(needle));
    return;
  }
  Maybe<Admission> admission =
      isLaterValue ? Some(Admission::Own)
      : aRead.mLookup
          ? AdmitLookup(aRead.mLookup->table->hash(), needle.mSite)
      : own ? AdmitCompare(*own, needle)
            : Admit(record, distinctKey, keyless);
  if (!admission) {
    return;
  }

  // Before CopyTable(), which can collect the garbage that the taint is then.
  OriginsOfRead origins = NoteSteps(aRead);
  record.mTextOrigin = std::move(origins.mText);
  record.mOtherTextOrigin = std::move(origins.mOther);
  record.mMessageOrigins = MessageOriginsOf(aRead);
  if (aRead.mNames || aRead.mNamesUTF8) {
    record.mHasNames = true;
    uint32_t count = aRead.mNames ? aRead.mNames->Length()
                                  : aRead.mNamesUTF8->Length();
    for (uint32_t i = 0; i < count && i < kNamesMax; i++) {
      if (aRead.mNames ? IsOfCookie(&aRead.mNames->ElementAt(i))
                       : IsOfCookie(&aRead.mNamesUTF8->ElementAt(i))) {
        record.mNamesCut = true;
        continue;
      }
      nsString name;
      if (aRead.mNames) {
        CopyUntainted(aRead.mNames->ElementAt(i), name);
      } else {
        CopyUntaintedUTF8(aRead.mNamesUTF8->ElementAt(i), name);
      }
      CutTo(name, kKeyCut, &record.mNamesCut);
      record.mNames.AppendElement(std::move(name));
    }
    if (count > kNamesMax) {
      record.mNamesCut = true;
    }
  }
  if (aRead.mLookup && !CopyTable(aCx, *aRead.mLookup->table, record)) {
    JS_ClearPendingException(aCx);
  }
  if (aRead.mFrameName) {
    record.mHasFrame = true;
    CopyUntainted(*aRead.mFrameName, record.mFrameName);
    CopyUntainted(*aRead.mFrameSrc, record.mFrameSrc);
    CutTo(record.mFrameName, kKeyCut);
    CutTo(record.mFrameSrc, kKeyCut);
  }
  record.mCount = aRead.mCount;
  record.mValueMatch = aRead.mValueMatch;
  if (aRead.mTaintSources) {
    record.mTaintSources = aRead.mTaintSources->Clone();
  }

  // Excerpts are the first thing dropped under byte pressure.
  bool wantsExcerpt = aRead.mValue || aRead.mValueUTF8 || aRead.mValueTag;
  const bool hasRoomForExcerpt = mBytes <= kByteCap / 2;
  if (aRead.mOtherValue && hasRoomForExcerpt) {
    record.mHasOtherExcerpt = true;
    CopyUntainted(*aRead.mOtherValue, record.mOtherExcerpt);
    CutTo(record.mOtherExcerpt, kExcerptCut);
    record.mOtherExcerptBegin = aRead.mOtherValueBegin;
  }
  if (wantsExcerpt && !hasRoomForExcerpt) {
    mDropped.mExcerpt++;
    mDroppedChanged = true;
  } else if (aRead.mValue) {
    record.mHasExcerpt = true;
    CopyUntainted(*aRead.mValue, record.mExcerpt);
    CutTo(record.mExcerpt, kExcerptCut);
    record.mExcerptBegin = aRead.mValueBegin;
  } else if (aRead.mValueUTF8) {
    record.mHasExcerpt = true;
    CopyUntaintedUTF8(*aRead.mValueUTF8, record.mExcerpt);
    CutTo(record.mExcerpt, kExcerptCut);
  } else if (aRead.mValueTag) {
    record.mHasExcerpt = true;
    record.mExcerpt.AssignASCII(aRead.mValueTag);
  }

  if (aRead.mChannel) {
    record.mChannel = aRead.mChannel;
    if (aRead.mOrigin) {
      CopyUntainted(*aRead.mOrigin, record.mOrigin);
      CutTo(record.mOrigin, kFilenameCut);
    }
    record.mTrusted = aRead.mTrusted;
  }
  if (aInputUrl) {
    record.mHasInputUrl = true;
    CopyUntainted(*aInputUrl, record.mInputUrl);
    CutTo(record.mInputUrl, kFilenameCut);
  }

  // The full location is computed once per record, from the same frame as the
  // site key.
  record.mSite = CodePlace(aLocation ? *aLocation : JS_GetTaintLocation(aCx));
  record.mTier = aSite.tier;

  record.mHasOwnBudget = own != nullptr;
  const size_t bytes =
      own ? 0 : record.Bytes() + 2 * (kEntryOverhead + dedupKey.Length());
  if (mBytes + bytes > kByteCap) {
    mDropped.mBytes++;
    mDroppedChanged = true;
    QueueFlush();
    return;
  }
  mBytes += bytes;
  if (own) {
    own->Take(record.Bytes());
  }
  Count(*admission, record.mSource);
  if (record.mKind == InputReportKind::Property &&
      *admission == Admission::Repeat && record.mMarkId != 0) {
    mRepeatsPerObject.LookupOrInsert(record.mMarkId, 0)++;
  }
  record.mSeq = NextTaintNumber();
  if (isCompare) {
    NoteNeedle(needle, record.mSeq);
  }
  ReadPlace* place = mPlaces.GetOrInsertNew(dedupKey);
  record.mCallers =
      aCallers ? *aCallers : FindCallers(aCx, aRead, record.mIsOfMessage);
  if (record.mCallers.mStack == 0) {
    Drop(mDropped.mCallers);
  }
  if (record.HasOtherCallers()) {
    if (!place->mCallers) {
      place->mCallers = MakeUnique<KnownCallers>();
      place->mCallers->mWithOutermost = record.mIsOfMessage;
    }
    // Several values can come from the same callers.
    if (!place->mCallers->mTold.Contains(record.mCallers)) {
      place->mCallers->mTold.AppendElement(record.mCallers);
    }
  }
  place->RoomFor(place->IsOfFurtherSender(unsent)).Take();
  place->mValues.AppendElement(ReadPlace::Value{value, double(record.mSeq), 1,
                                                false, unsent.valueOr(value)});
  if (!own && !mDistinct.Contains(distinctKey)) {
    mDistinct.Insert(distinctKey);
    mDistinctPerKind[uint8_t(record.mKind)]++;
  }
  Store(std::move(record));
}

// The budget of its own of a record that dedup did not fold, or null.
OwnBudget* InputReportBuffer::BudgetFor(const InputReportRecord& aRecord,
                                        OwnBudget* aLaterValue,
                                        const Needle& aNeedle) {
  if (aRecord.mKind == InputReportKind::Lookup) {
    return &mLookups;
  }
  if (aRecord.IsOfTwoInputs()) {
    return &mComparedInputs;
  }
  if (aLaterValue) {
    return aLaterValue;
  }
  const ComparePlace* place = mComparePlaces.Get(aNeedle.mSite);
  return place && place->mNeedles >= aNeedle.mCap ? &mFurtherNeedles : nullptr;
}

// Checks the budgets of a record that dedup did not fold. Completeness comes
// first: the first record of a distinct name is the last thing dropped.
Maybe<InputReportBuffer::Admission> InputReportBuffer::Admit(
    const InputReportRecord& aRecord, const nsCString& aDistinctKey,
    bool aKeyless) {
  auto drop = [this](uint32_t& aCounter) { return Drop(aCounter); };
  if (mPlaces.Count() >= kDedupEntries) {
    return drop(mDropped.mDedupTable);
  }
  bool distinct = !mDistinct.Contains(aDistinctKey);
  if (aRecord.mKind == InputReportKind::Enumerate) {
    if (mEnumerates >= kEnumerateRecords) {
      return drop(mDropped.mKindBudget);
    }
    return Some(Admission::Enumerate);
  }
  if (aKeyless) {
    uint32_t sites = mKeylessSites.MaybeGet(nsDependentCString(aRecord.mSource))
                         .valueOr(0);
    if (!distinct &&
        (sites >= kKeylessSitesPerSource || mBytes > kByteCap / 10 * 9)) {
      return drop(mDropped.mKeylessSite);
    }
    return Some(Admission::Keyless);
  }
  if (distinct) {
    if (mDistinctPerKind[uint8_t(aRecord.mKind)] >= kDistinctKeysPerKind) {
      return drop(mDropped.mDistinctKey);
    }
    return Some(Admission::Distinct);
  }
  if (aRecord.mKind == InputReportKind::Property && aRecord.mMarkId != 0 &&
      !StaticPrefs::tainting_input_report_tier_in_key() &&
      mRepeatsPerObject.MaybeGet(aRecord.mMarkId).valueOr(0) >=
          kMaxRepeatRecordsPerObject) {
    return drop(mDropped.mObjectRepeat);
  }
  // Compare records have repeats of their own, so that a library that
  // compares in a loop cannot use up the repeats of the other kinds.
  bool compare = aRecord.mKind == InputReportKind::Compare;
  if ((compare ? mCompareRepeats : mRepeats) >= kRepeatRecords ||
      mBytes > kByteCap / 4 * 3) {
    return drop(mDropped.mRepeat);
  }
  return Some(compare ? Admission::CompareRepeat : Admission::Repeat);
}

Nothing InputReportBuffer::Drop(uint32_t& aCounter) {
  aCounter++;
  mDroppedChanged = true;
  QueueFlush();
  return Nothing();
}

// Checks the budgets of lookup records and notes the table at its site.
Maybe<InputReportBuffer::Admission> InputReportBuffer::AdmitLookup(
    uint32_t aTable, const nsCString& aSite) {
  if (mPlaces.Count() >= kDedupEntries) {
    return Drop(mDropped.mDedupTable);
  }
  if (!mLookups.HasRoom()) {
    return Drop(mDropped.mLookupBudget);
  }
  nsTArray<uint32_t>& tables = mLookupSiteTables.LookupOrInsert(aSite);
  if (!tables.Contains(aTable)) {
    if (tables.Length() >= kMaxTablesPerLookupSite) {
      return Drop(mDropped.mLookupSiteCap);
    }
    tables.AppendElement(aTable);
  }
  return Some(Admission::Own);
}

// Checks the budget of a comparison of two inputs or of a further needle.
Maybe<InputReportBuffer::Admission> InputReportBuffer::AdmitCompare(
    OwnBudget& aBudget, const Needle& aNeedle) {
  if (mPlaces.Count() >= kDedupEntries) {
    return Drop(mDropped.mDedupTable);
  }
  if (aBudget.HasRoom()) {
    return Some(Admission::Own);
  }
  if (&aBudget != &mFurtherNeedles) {
    return Drop(mDropped.mComparedInputsBudget);
  }
  const InputEntry input = EntryOf(aNeedle);
  if (!input) {
    return Drop(mDropped.mCompareSiteCap);
  }
  LeaveOut(input);
  return Nothing();
}

// The entry of the needle's input at its place, which is empty before the first
// record of the input there.
InputEntry InputReportBuffer::EntryOf(const Needle& aNeedle) const {
  ComparePlace* place = mComparePlaces.Get(aNeedle.mSite);
  const Maybe<size_t> index = place ? place->Find(aNeedle) : Nothing();
  return index ? InputEntry{place, *index} : InputEntry();
}

// Whether the input has no record with this needle at the place.
bool InputReportBuffer::IsNewNeedle(const Needle& aNeedle) const {
  const InputEntry input = EntryOf(aNeedle);
  return !input || !input->mNeedles.Contains(aNeedle.mHash);
}

// Whether a place that compares an input with a long list leaves a new needle
// out. It keeps the first ones, and some more that matched.
bool InputReportBuffer::LeavesNeedleOut(const Needle& aNeedle) {
  const InputEntry input = EntryOf(aNeedle);
  if (!input || input->mNeedles.Count() < aNeedle.mCap ||
      (aNeedle.mMatched && input->mFurtherMatches < kMaxFurtherMatches)) {
    return false;
  }
  LeaveOut(input);
  return true;
}

// Counts a comparison of an input that has no record.
void InputReportBuffer::LeaveOut(const InputEntry& aInput) {
  aInput->mLeftOut++;
  aInput->mGrew = true;
  if (!aInput.mPlace->mGrew) {
    aInput.mPlace->mGrew = true;
    mGrownComparePlaces.AppendElement(aInput.mPlace);
  }
  mDropped.mCompareSiteCap++;
  mDroppedChanged = true;
  QueueFlush();
}

// Notes the needle of the compare record |aSeq| at its place.
void InputReportBuffer::NoteNeedle(const Needle& aNeedle, uint64_t aSeq) {
  ComparePlace* place = mComparePlaces.GetOrInsertNew(aNeedle.mSite);
  Maybe<size_t> index = place->Find(aNeedle);
  if (!index) {
    index.emplace(place->mInputs.Length());
    ComparePlace::Input* added = place->mInputs.AppendElement();
    added->mHash =
        ComparePlace::IsShared(*index) ? aNeedle.mSources : aNeedle.mInput;
    added->mSeq = double(aSeq);
  }
  ComparePlace::Input& input = place->mInputs[*index];
  if (input.mNeedles.Contains(aNeedle.mHash)) {
    return;
  }
  if (input.mNeedles.Count() >= aNeedle.mCap) {
    input.mFurtherMatches++;
  }
  input.mNeedles.Insert(aNeedle.mHash);
  place->mNeedles++;
}

bool InputReportBuffer::NoteSender(uint64_t aWindow) {
  mSourceReads++;
  const bool isFirstOfTask =
      mSenders.IsEmpty() || !mSenders.LastElement().mIsOfThisTask;
  mSenders.RemoveElementsBy(
      [aWindow](const Sender& known) { return known.mWindow == aWindow; });
  if (mSenders.Length() >= kMaxSenders) {
    mSenders.RemoveElementAt(0);
    mDropped.mSenders++;
    mDroppedChanged = true;
    QueueFlush();
  }
  mSenders.AppendElement(Sender{aWindow, true});
  return isFirstOfTask;
}

void InputReportBuffer::EndTaskOfSenders() {
  for (Sender& sender : mSenders) {
    sender.mIsOfThisTask = false;
  }
}

// When both sent messages, the sender is the one whose message the code looked
// at last.
Maybe<InputReportBuffer::FoundSender> InputReportBuffer::FindSender(
    uint64_t aFirst, uint64_t aSecond) const {
  for (const Sender& sender : Reversed(mSenders)) {
    if (sender.mWindow == aFirst || sender.mWindow == aSecond) {
      return Some(
          FoundSender{sender.mWindow == aSecond, sender.mIsOfThisTask});
    }
  }
  return Nothing();
}

void InputReportBuffer::Count(Admission aAdmission, const char* aSource) {
  switch (aAdmission) {
    case Admission::Enumerate:
      mEnumerates++;
      break;
    case Admission::Keyless:
      mKeylessSites.LookupOrInsert(nsDependentCString(aSource), 0)++;
      break;
    case Admission::Distinct:
      break;
    case Admission::Repeat:
      mRepeats++;
      break;
    case Admission::CompareRepeat:
      mCompareRepeats++;
      break;
    case Admission::Own:
      break;
  }
}

// Counts reads of a value that has a record at a known place, or returns null.
const ReadPlace::Value* InputReportBuffer::CountKnownValue(ReadPlace& aPlace,
                                                           HashNumber aValue,
                                                           uint32_t aReads) {
  for (ReadPlace::Value& known : aPlace.mValues) {
    if (known.mHash == aValue) {
      known.mReads += aReads;
      known.mGrew = true;
      NoteGrown(aPlace);
      return &known;
    }
  }
  return nullptr;
}

// Notes how the texts of a record of the engine were made, and returns the
// origins of both. A read of a source makes its text itself.
OriginsOfRead InputReportBuffer::NoteSteps(const InputRead& aRead) {
  OriginsOfRead origins;
  origins.mText.mLastStep = LastStepOf(aRead);
  const auto addSteps = [&](const StringTaint& aTaint, uint32_t aLength,
                            OriginOfText& aOrigin) {
    const auto [origin, isWhole] = mStacks.AddSteps(
        aTaint, aLength, mSeconds, mStepsOfTexts, mCallerStacks);
    if (!isWhole) {
      Drop(mDropped.mSteps);
    }
    if (aOrigin.mLastStep == aTaint.numberOfLastStep()) {
      aOrigin = origin;
    }
  };
  if (aRead.mTaint) {
    addSteps(*aRead.mTaint, aRead.mTextLength, origins.mText);
  }
  if (aRead.mOtherTaint) {
    origins.mOther.mLastStep = aRead.mOtherTaint->numberOfLastStep();
    addSteps(*aRead.mOtherTaint, aRead.mOtherTextLength, origins.mOther);
  }
  if (aRead.mObjectFlow && *aRead.mObjectFlow) {
    addSteps(SafeStringTaint(*aRead.mObjectFlow, 1), 0, origins.mText);
    // It is no text of its own.
    origins.mText.mFrom = Nothing();
  }
  return origins;
}

// Notes when a value came again, if there is room. Returns the callers if it
// looked for them.
Maybe<CallersOfRead> InputReportBuffer::NoteTime(
    JSContext* aCx, const InputRead& aRead, const CallersOfRead* aCallers,
    ReadPlace& aPlace, const ReadPlace::Value& aValue) {
  return TakeTime(aPlace) ? Some(AddTime(aCx, aRead, aCallers, aPlace, aValue))
                          : Nothing();
}

// A worker does not tell its repeats.
bool InputReportBuffer::TakeTime(ReadPlace& aPlace) {
  return aPlace.mTimes.Take(mSeconds, kTimesAtOnce, 1) && NS_IsMainThread() &&
         mTimesLeft.Take(mSeconds, kTimesOfDocument, kTimesOfDocumentPerSecond);
}

CallersOfRead InputReportBuffer::AddTime(JSContext* aCx, const InputRead& aRead,
                                         const CallersOfRead* aCallers,
                                         const ReadPlace& aPlace,
                                         const ReadPlace::Value& aValue) {
  const double when = double(NextTaintNumber());
  const bool withOutermost = aPlace.mCallers && aPlace.mCallers->mWithOutermost;
  const CallersOfRead callers =
      aCallers ? *aCallers : FindCallers(aCx, aRead, withOutermost);
  mTimes.AppendElement(
      RepeatTime{aValue.mSeq, when, NoteSteps(aRead).mText, callers.mStack});
  return callers;
}

// Counts reads of a value that gets no record at a known place.
void InputReportBuffer::CountOtherValue(ReadPlace& aPlace, uint32_t aReads) {
  aPlace.mOtherReads += aReads;
  aPlace.mOthersGrew = true;
  NoteGrown(aPlace);
}

void InputReportBuffer::NoteGrown(ReadPlace& aPlace) {
  if (!aPlace.mGrew) {
    aPlace.mGrew = true;
    mGrownPlaces.AppendElement(&aPlace);
  }
  QueueFlush();
}

// Notes the callers of a read that makes no record, when they are new.
void InputReportBuffer::NoteCallers(JSContext* aCx, const InputRead& aRead,
                                    const CallersOfRead* aCallers,
                                    ReadPlace& aPlace, bool aOfNameLookup) {
  KnownCallers* known = aPlace.mCallers.get();
  if (!known || known->mIsFull) {
    return;
  }
  const bool withOutermost = known->mWithOutermost;
  if (!aCallers) {
    const HashNumber hash = AddToHash(
        JS::HashOfPageStack(aCx, withOutermost ? SIZE_MAX : kCallers + 1),
        HashOfOriginSite(aRead));
    if (known->HasHash(hash)) {
      return;
    }
    known->AddHash(hash);
  }
  const CallersOfRead callers =
      aCallers
          ? *aCallers
          : mStacks.Find(aCx, aRead, withOutermost,
                         aOfNameLookup ? mNameLookupStacks : mCallerStacks);
  if (known->mTold.Contains(callers)) {
    return;
  }
  known->mIsFull = known->mTold.Length() >= kStacksOfName;
  if (known->mIsFull || callers.mStack == 0) {
    Drop(aOfNameLookup ? mDropped.mNameLookupCallers : mDropped.mCallers);
  }
  if (known->mIsFull) {
    return;
  }
  known->mTold.AppendElement(callers);
  if (callers.mStack != 0) {
    mOtherCallers.AppendElement(
        std::make_pair(aPlace.mValues[0].mSeq, callers));
  }
}

// The budget of a lookup of a name, and what counts those without room.
std::pair<OwnBudget*, uint32_t*> InputReportBuffer::BudgetOfNameLookup(
    const InputReportRecord& aRecord) {
  if (aRecord.mKind == InputReportKind::Clobbering) {
    return {&mClobbering, &mDropped.mClobbering};
  }
  return {aRecord.mNameLookup.mSuppliers.mElements ? &mSuppliedLookups
                                                   : &mUndefinedLookups,
          &mDropped.mUndefinedLookups};
}

bool InputReportBuffer::TakeRoom(LimitedGroup& aGroup, uint32_t aMax,
                                 uint64_t aSeq) {
  if (aGroup.mRecords >= aMax) {
    return false;
  }
  if (aGroup.mRecords++ == 0) {
    aGroup.mSeq = double(aSeq);
  }
  return true;
}

// Whether a new pair of place and name has a record. A place can ask for names
// without end when it computes them, and a page asks for a name of the document
// and for the fields of a property descriptor at very many places. |aSeq| is
// the number that its record would get.
bool InputReportBuffer::AdmitToGroup(JSContext* aCx,
                                     const JS::NameLookup& aLookup,
                                     const nsCString& aPlace,
                                     const nsCString& aName, uint64_t aSeq) {
  const bool isOfName = aLookup.isFound || aLookup.options;
  if (aLookup.answeredBy ||
      (!isOfName && strcmp(aLookup.operation, "GetProp") == 0)) {
    return true;
  }
  nsAutoCString key(aLookup.isFound ? "found|"
                    : isOfName      ? "field|"
                                    : "place|");
  key.Append(isOfName ? aName : aPlace);
  LimitedGroup* group = mLimitedGroups.GetOrInsertNew(key);
  if (TakeRoom(*group, isOfName ? kMaxPlacesPerName : kMaxNamesPerPlace,
               aSeq)) {
    return true;
  }
  if (!isOfName) {
    // Code in a timer has none, and its group is another one all the same.
    key.AppendLiteral("|callers");
    JS::ForEachInputReadCaller(
        aCx, kNamesCallers, false, [&key](const JS::InputReadCaller& aFrame) {
          key.AppendPrintf("|%u", CodePlace(aFrame.location()).Hash());
        });
    if (TakeRoom(*mLimitedGroups.GetOrInsertNew(key), kMaxNamesPerPlace,
                 aSeq)) {
      return true;
    }
  }
  const HashNumber other = HashString(isOfName ? aPlace : aName);
  if (group->mOthers.Count() < kMaxOthers &&
      group->mOthers.EnsureInserted(other)) {
    if (!group->mGrew) {
      group->mGrew = true;
      mGrownGroups.AppendElement(std::make_pair(group, isOfName));
    }
    Drop(aLookup.isFound ? mDropped.mClobberingPlacesCap
         : isOfName      ? mDropped.mUndefinedPlacesCap
                         : mDropped.mUndefinedNamesCap);
  }
  return false;
}

void InputReportBuffer::AddNameLookup(JSContext* aCx,
                                      const JS::NameLookup& aLookup,
                                      Suppliers aSuppliers,
                                      const char* aOptions) {
  InputReportRecord record;
  record.mKind = aLookup.isFound ? InputReportKind::Clobbering
                                 : InputReportKind::UndefinedLookup;
  record.mOperation = aLookup.operation;
  record.mNameLookup = {aSuppliers, aLookup.answeredBy, aOptions};
  record.mHasKey = aLookup.hasKey;
  record.mKey.Assign(aLookup.key.data(), aLookup.key.size());
  CutTo(record.mKey, kKeyCut, &record.mKeyCut);
  record.mTable.Assign(aLookup.table.data(), aLookup.table.size());
  CutTo(record.mTable, kTableNameCut);

  // Where elements are asked, each class of objects has a record of its own:
  // what an attacker has to write is another thing for a window, a document and
  // a form. An element is told apart from other objects too, since in another
  // browser its place can be taken by a list of elements.
  const bool isOfElement = aLookup.object.isObject() && !aSuppliers.mElements &&
                           IS_INSTANCE_OF(Element, &aLookup.object.toObject());
  nsAutoCString place;
  place.AppendPrintf(
      "%s|%u:%u:%u|%d%d%d|%s|%s", aLookup.operation, aLookup.site.sourceId,
      aLookup.site.sourceStart, aLookup.site.pcOffset, aLookup.isFound,
      aSuppliers.mElements, isOfElement,
      aLookup.answeredBy ? aLookup.answeredBy : "", aOptions ? aOptions : "");
  if (aSuppliers.mElements) {
    place.AppendLiteral("|");
    AppendUTF16toUTF8(record.mTable, place);
  }
  nsAutoCString name;
  AppendUTF16toUTF8(record.mKey, name);
  nsAutoCString key(place);
  key.AppendLiteral("|");
  key.Append(name);

  if (ReadPlace* known = mNameLookups.Get(key)) {
    const size_t lists = mOtherCallers.Length();
    NoteCallers(aCx, InputRead(), nullptr, *known, /* aOfNameLookup = */ true);
    if (mOtherCallers.Length() != lists) {
      QueueFlush();
    }
    return;
  }
  const auto [budget, dropped] = BudgetOfNameLookup(record);
  if (!budget->HasRoom()) {
    if (mLeftOutLookups.Count() < kMaxLeftOut &&
        mLeftOutLookups.EnsureInserted(HashString(key))) {
      Drop(*dropped);
    }
    return;
  }
  record.mSeq = NextTaintNumber();
  if (!AdmitToGroup(aCx, aLookup, place, name, record.mSeq)) {
    return;
  }
  record.mSite = CodePlace(JS_GetTaintLocation(aCx));
  record.mTier = aLookup.site.tier;
  record.mHasOwnBudget = true;
  budget->Take(record.Bytes());

  ReadPlace* asked = mNameLookups.GetOrInsertNew(key);
  record.mCallers = mStacks.Find(aCx, InputRead(), false, mNameLookupStacks);
  if (record.mCallers.mStack == 0) {
    Drop(mDropped.mNameLookupCallers);
  }
  asked->mCallers = MakeUnique<KnownCallers>();
  asked->mCallers->mTold.AppendElement(record.mCallers);
  asked->mValues.AppendElement(ReadPlace::Value{0, double(record.mSeq)});
  Store(std::move(record));
}

namespace {

RecentPlace PlaceOf(const JS::InputRecord& aRecord,
                    const JS::InputReadSite& aSite, HashNumber aKey) {
  return {aRecord.source,          aRecord.operation, aSite.sourceId,
          aSite.sourceStart,       aSite.pcOffset,    SourcesOfInput(aRecord),
          aRecord.otherSourceMask, aKey,              aRecord.present,
          aRecord.position.isSome()};
}

RecentPlace PlaceOfRepeats(const JS::InputRecord& aRecord,
                           const JS::InputReadSite& aSite) {
  return PlaceOf(aRecord, aSite,
                 aRecord.table
                     ? aRecord.table->hash()
                     : AddToHash(HashOfNeedle(aRecord), aRecord.inputNames));
}

}  // namespace

void InputReportBuffer::NoteRecent(const JS::InputRecord& aRecord,
                                   const JS::InputReadSite& aSite,
                                   ReadPlace* aReads) {
  // The key of a place of wasm has its file name and one of a test its tier.
  if (aSite.sourceId != 0 &&
      !StaticPrefs::tainting_input_report_tier_in_key()) {
    mRecentPlaces.Note(PlaceOfRepeats(aRecord, aSite), aReads);
  }
}

// Counts a repeat of what a place has a record for, or a lookup or a read of a
// name that it would leave out, before a record is built.
bool InputReportBuffer::CountRecent(JSContext* aCx,
                                    const JS::InputRecord& aRecord,
                                    const InputRead& aRead,
                                    const JS::InputReadSite& aSite) {
  ReadPlace* reads = mRecentPlaces.Find(PlaceOfRepeats(aRecord, aSite));
  if (!reads) {
    return false;
  }
  if (const ReadPlace::Value* told =
          CountKnownValue(*reads, HashOfValue(aRead), 1)) {
    const Maybe<CallersOfRead> found =
        NoteTime(aCx, aRead, nullptr, *reads, *told);
    NoteCallers(aCx, aRead, found.ptrOr(nullptr), *reads);
    return true;
  }
  // A new text that is compared can need a record without room (IsNewNeedle).
  if (aRead.mCompare) {
    return false;
  }
  const bool isOfFurtherSender =
      reads->IsOfFurtherSender(HashWithoutSenders(aRead));
  const OwnBudget& own =
      aRead.mLookup ? mLookups : BudgetOfValue(isOfFurtherSender);
  if (mBytes <= kByteCap / 2 && own.HasRoom() &&
      reads->RoomFor(isOfFurtherSender).IsLeft()) {
    return false;
  }
  CountOtherValue(*reads, 1);
  NoteCallers(aCx, aRead, nullptr, *reads);
  return true;
}

// Notes who repeats a check of a sender. Mostly another read of the source of a
// message brings another listener, and pages compare windows for other reasons
// in hot code. So this looks a few times after each such read.
void InputReportBuffer::NoteListener(JSContext* aCx, ReadPlace& aPlace) {
  KnownCallers* known = aPlace.mCallers.get();
  if (!known) {
    return;
  }
  if (known->mSourceRead != mSourceReads) {
    known->mSourceRead = mSourceReads;
    known->mChecks = 0;
  }
  if (known->mChecks < kChecksPerSourceRead) {
    known->mChecks++;
    NoteCallers(aCx, InputRead(), nullptr, aPlace);
  }
}

// Of two equal texts in different buffers it says no, which costs time only.
static bool HasSameBuffer(const nsString& aOne, const nsString& aOther) {
  return aOne.Length() == aOther.Length() &&
         (aOne.IsEmpty() || aOne.get() == aOther.get());
}

bool InputReportBuffer::CountRepeatedCheck(JSContext* aCx,
                                           const RecentPlace& aCheck,
                                           const nsString& aFrameName,
                                           const nsString& aFrameSrc) {
  if (mRepeatedChecks.IsEmpty()) {
    return false;
  }
  const RepeatedCheck& known =
      mRepeatedChecks[RecentIndex(aCheck, kRepeatedChecks)];
  if (!known.mReads || known.mCheck != aCheck ||
      !HasSameBuffer(known.mFrameName, aFrameName) ||
      !HasSameBuffer(known.mFrameSrc, aFrameSrc)) {
    return false;
  }
  if (const ReadPlace::Value* told =
          CountKnownValue(*known.mReads, known.mValue, 1)) {
    // Mostly there is no room, and then no read has to be made.
    if (TakeTime(*known.mReads)) {
      AddTime(aCx, InputRead(), nullptr, *known.mReads, *told);
    }
    NoteListener(aCx, *known.mReads);
    return true;
  }
  if (mBytes <= kByteCap / 2 && mLaterValues.HasRoom() &&
      known.mReads->RoomFor(false).IsLeft()) {
    // It gets a record.
    return false;
  }
  CountOtherValue(*known.mReads, 1);
  NoteListener(aCx, *known.mReads);
  return true;
}

void InputReportBuffer::NoteFullPlace(const JS::InputRecord& aCompare,
                                      const JS::InputReadSite& aSite,
                                      const InputEntry& aInput) {
  // The key of a place of wasm has its file name.
  if (aSite.sourceId != 0) {
    const RecentPlace place = PlaceOf(aCompare, aSite, HashOfText(aCompare));
    mFullPlaces[RecentIndex(place, mFullPlaces.size())] = {place, aInput};
  }
}

// Counts a comparison of an input at a place that has its fill of them. One with a
// needle that the place has told goes on to Add(), which counts it by the record.
bool InputReportBuffer::CountAtFullPlace(const JS::InputRecord& aCompare,
                                         const JS::InputReadSite& aSite) {
  const RecentPlace place = PlaceOf(aCompare, aSite, HashOfText(aCompare));
  const auto& [known, input] =
      mFullPlaces[RecentIndex(place, mFullPlaces.size())];
  if (!input || known != place ||
      input->mNeedles.Contains(HashOfNeedle(aCompare))) {
    return false;
  }
  LeaveOut(input);
  return true;
}

// The counts that grew since the last call.
GrownCounts InputReportBuffer::TakeGrownCounts() {
  GrownCounts grown;
  grown.mTimes = std::move(mTimes);
  mTimes.Clear();
  for (ReadPlace* place : mGrownPlaces) {
    for (ReadPlace::Value& value : place->mValues) {
      if (value.mGrew) {
        grown.mCounts.AppendElement(std::make_pair(value.mSeq, value.mReads));
        value.mGrew = false;
      }
    }
    if (place->mOthersGrew) {
      grown.mOthers.AppendElement(
          std::make_pair(place->mValues[0].mSeq, place->mOtherReads));
      place->mOthersGrew = false;
    }
    place->mGrew = false;
  }
  mGrownPlaces.Clear();
  for (ComparePlace* place : mGrownComparePlaces) {
    for (size_t i = 0; i < place->mInputs.Length(); i++) {
      ComparePlace::Input& input = place->mInputs[i];
      if (input.mGrew) {
        (ComparePlace::IsShared(i) ? grown.mOtherInputs : grown.mOtherKeys)
            .AppendElement(std::make_pair(input.mSeq, input.mLeftOut));
        input.mGrew = false;
      }
    }
    place->mGrew = false;
  }
  mGrownComparePlaces.Clear();
  for (const auto& [group, isOfName] : mGrownGroups) {
    (isOfName ? grown.mOtherPlaces : grown.mOtherNames)
        .AppendElement(std::make_pair(group->mSeq, group->mOthers.Count()));
    group->mGrew = false;
  }
  mGrownGroups.Clear();
  grown.mOtherCallers = std::move(mOtherCallers);
  mOtherCallers.Clear();
  grown.mStacks = mStacks.Take();
  return grown;
}

void InputReportBuffer::Store(InputReportRecord&& aRecord) {
  if (!mPending.AppendElement(std::move(aRecord), fallible)) {
    mDropped.mOom++;
    mDroppedChanged = true;
  }
  QueueFlush();
}

nsTArray<InputReportRecord> InputReportBuffer::TakePending() {
  nsTArray<InputReportRecord> records = std::move(mPending);
  for (const InputReportRecord& record : records) {
    if (!record.mHasOwnBudget) {
      mBytes -= std::min(mBytes, record.Bytes());
    }
  }
  ForgetPendingBytes();
  return records;
}

void InputReportBuffer::ForgetPendingBytes() {
  for (OwnBudget* budget :
       {&mLaterValues, &mFurtherSenders, &mLookups, &mComparedInputs,
        &mFurtherNeedles, &mCallerStacks, &mUndefinedLookups, &mSuppliedLookups,
        &mClobbering, &mNameLookupStacks}) {
    budget->mBytes = 0;
  }
  mStepsOfTexts.mBytes = 0;
}

// The budget of a record that a worker made, or null, and what counts those
// without room.
std::pair<OwnBudget*, uint32_t*> InputReportBuffer::BudgetOfWorkerRecord(
    const InputReportRecord& aRecord) {
  if (aRecord.IsNameLookup()) {
    return BudgetOfNameLookup(aRecord);
  }
  if (aRecord.mKind == InputReportKind::Lookup) {
    return {&mLookups, &mDropped.mLookupBudget};
  }
  if (aRecord.IsOfTwoInputs()) {
    return {&mComparedInputs, &mDropped.mComparedInputsBudget};
  }
  return {nullptr, &mDropped.mBytes};
}

void InputReportBuffer::AddFromWorker(nsTArray<InputReportRecord>&& aRecords,
                                      ToldOnce::News&& aStacks,
                                      const nsAString& aWorkerUrl,
                                      const Dropped& aDropped) {
  // Records share one buffer of the URL, cut once.
  nsString url(aWorkerUrl);
  CutTo(url, kFilenameCut);
  mDropped.Add(aDropped);
  mDroppedChanged = true;
  mStacks.Add(std::move(aStacks));
  for (InputReportRecord& record : aRecords) {
    record.mWorkerUrl = url;
    const auto [own, dropped] = BudgetOfWorkerRecord(record);
    record.mHasOwnBudget = own != nullptr;
    size_t& pending = own ? own->mBytes : mBytes;
    size_t bytes = record.Bytes();
    if (pending + bytes > (own ? own->mMaxBytes : kByteCap)) {
      (*dropped)++;
      continue;
    }
    if (!mPending.AppendElement(std::move(record), fallible)) {
      mDropped.mOom++;
      continue;
    }
    pending += bytes;
  }
  // They have the numbers of when they were made, and the window can have made
  // records since.
  std::stable_sort(mPending.begin(), mPending.end(),
                   [](const auto& aFirst, const auto& aSecond) {
                     return aFirst.mSeq < aSecond.mSeq;
                   });
  QueueFlush();
}

void InputReportBuffer::AddReflection(const ReflectionRecord& aReflection,
                                      uint32_t aCount) {
  InputReportRecord record;
  record.mKind = InputReportKind::Reflection;
  record.mSource = "server.reflection";
  record.mOperation = ReflectionWhereName(aReflection.mWhere);
  record.mWhere = record.mOperation;
  record.mPresent = true;
  record.mHasSite = false;
  record.mHasKey = true;
  CopyUntaintedUTF8(aReflection.mKey, record.mKey);
  record.mKeyCut = aReflection.mKeyCut;
  CutTo(record.mKey, kKeyCut, &record.mKeyCut);
  CopyUntaintedUTF8(aReflection.mCanary, record.mCanary);
  CutTo(record.mCanary, kCanaryCut, &record.mCanaryCut);
  record.mUrlEcho = aReflection.mUrlEcho;
  if (aReflection.mTainted && StaticPrefs::tainting_active() &&
      StaticPrefs::tainting_source_server_reflection()) {
    record.mTaintSources.AppendElement("server.reflection"_ns);
  }
  if (!aReflection.mInputUrl.IsEmpty()) {
    record.mHasInputUrl = true;
    CopyUntaintedUTF8(aReflection.mInputUrl, record.mInputUrl);
    CutTo(record.mInputUrl, kFilenameCut);
  }

  // Length prefixes keep a '|' in the key or canary from colliding.
  nsAutoCString key;
  key.AppendPrintf("reflection|%u:", record.mKey.Length());
  AppendUTF16toUTF8(record.mKey, key);
  key.AppendPrintf("|%s|%u:", record.mWhere, record.mCanary.Length());
  AppendUTF16toUTF8(record.mCanary, key);
  if (record.mUrlEcho) {
    key.AppendLiteral("|url_echo");
  }

  if (ReadPlace* place = mPlaces.Get(key)) {
    CountKnownValue(*place, 0, aCount);
    return;
  }
  Maybe<Admission> admission = Admit(record, key, false);
  if (!admission) {
    return;
  }
  size_t bytes = record.Bytes() + 2 * (kEntryOverhead + key.Length());
  if (mBytes + bytes > kByteCap) {
    mDropped.mBytes++;
    mDroppedChanged = true;
    QueueFlush();
    return;
  }
  mBytes += bytes;
  Count(*admission, record.mSource);
  record.mSeq = NextTaintNumber();
  ReadPlace* place = mPlaces.GetOrInsertNew(key);
  place->mValues.AppendElement(ReadPlace::Value{0, double(record.mSeq)});
  if (aCount > 1) {
    CountKnownValue(*place, 0, aCount - 1);
  }
  if (!mDistinct.Contains(key)) {
    mDistinct.Insert(key);
    mDistinctPerKind[uint8_t(record.mKind)]++;
  }
  Store(std::move(record));
}

void InputReportBuffer::AddReflectionDrops(const ReflectionDrops& aDrops) {
  mDropped.mKindBudget += aDrops.mRecords;
  mDropped.mReflectionValues += aDrops.mValues;
  mDroppedChanged = true;
  QueueFlush();
}

void InputReportBuffer::AddStoredInputDrops(uint32_t aValues) {
  mDropped.mStoredInputs += aValues;
  mDroppedChanged = true;
  QueueFlush();
}

void InputReportBuffer::QueueFlush() {
  if (mFlushQueued) {
    return;
  }
  CycleCollectedJSContext* context = CycleCollectedJSContext::Get();
  if (!context) {
    return;
  }
  mFlushQueued = true;
  mSeconds = uint32_t((TimeStamp::Now() - mBegin).ToSeconds());
  RefPtr<InputReportFlushTask> task = new InputReportFlushTask(mGlobal);
  context->DispatchToMicroTask(task.forget());
}

// A dedicated worker, nested or not, hands its records to the main thread with
// the id of its owner window. That needs neither the Worker object nor the
// WorkerPrivate, so it also works when the owner has terminated the worker,
// after which runnables from the worker to its parent are dropped.
void InputReportBuffer::RelayToParent() {
  mFlushQueued = false;
  // Repeat counts stay in the worker. The window counts only its own records.
  GrownCounts grown = TakeGrownCounts();
  if (const size_t others = grown.mOtherCallers.Length()) {
    mDropped.mCallers += others;
    mDroppedChanged = true;
  }
  if (mPending.IsEmpty() && !mDroppedChanged && grown.mStacks.IsEmpty()) {
    return;
  }
  WorkerPrivate* worker = GetCurrentThreadWorkerPrivate();
  if (!worker) {
    return;
  }
  nsTArray<InputReportRecord> records = TakePending();
  Dropped dropped = mDropped;
  mDropped = Dropped();
  mDroppedChanged = false;
  uint64_t windowId = worker->WindowID();
  if (!worker->IsDedicatedWorker() || windowId == UINT64_MAX) {
    WarnDroppedWithoutWindow(records.Length());
    return;
  }
  nsString workerUrl(worker->ScriptURL());
  NS_DispatchToMainThread(NS_NewRunnableFunction(
      "InputReportBuffer::RelayToParent",
      [records = std::move(records), stacks = std::move(grown.mStacks),
       workerUrl, dropped, windowId]() mutable {
        nsGlobalWindowInner* window =
            nsGlobalWindowInner::GetInnerWindowWithId(windowId);
        if (window && !window->IsDying()) {
          window->EnsureInputReports().AddFromWorker(
              std::move(records), std::move(stacks), workerUrl, dropped);
        }
      }));
}

// Shared and service workers have no owner window, so their records are
// dropped. The first drop of each global logs one console warning with its
// count.
void InputReportBuffer::WarnDroppedWithoutWindow(size_t aCount) {
  mDropped.mNoWindow += aCount;
  if (mWarnedNoWindow || aCount == 0) {
    return;
  }
  mWarnedNoWindow = true;
  nsAutoString message;
  message.AppendLiteral("Foxhound: ");
  message.AppendInt(uint64_t(aCount));
  message.AppendLiteral(
      " input report records of a shared or service worker were dropped, "
      "because it has no owner window. Later drops of this worker are not "
      "logged.");
  NS_DispatchToMainThread(NS_NewRunnableFunction(
      "InputReportBuffer::WarnDroppedWithoutWindow", [message]() {
        nsContentUtils::LogSimpleConsoleError(message, "Foxhound"_ns, false,
                                              false,
                                              nsIScriptError::warningFlag);
      }));
}

// A batch whose event could not be built is lost. The own window's copy
// counts it, so that the next event reports it.
void InputReportBuffer::CountLostBatch(size_t aCount, bool aSubframe) {
  if (aSubframe) {
    return;
  }
  mDropped.mOom += aCount;
  mDroppedChanged = true;
}

void InputReportBuffer::AddZoneDrops(uint32_t aMarks, uint32_t aFullNames) {
  if (aMarks != 0 || aFullNames != 0) {
    mDropped.mZoneMarkCap += aMarks;
    mDropped.mObjectNamesCap += aFullNames;
    mDroppedChanged = true;
  }
}

void InputReportBuffer::NoteZoneMarkDrops(JS::Zone* aZone) {
  AddZoneDrops(JS::TakeDroppedZoneMarkCount(aZone),
               JS::TakeFullInputNamesCount(aZone));
}

void InputReportBuffer::Flush() {
  mFlushQueued = false;
  if (JSObject* global = mGlobal->GetGlobalJSObjectPreserveColor()) {
    NoteZoneMarkDrops(JS::GetObjectZone(global));
  }
  if (mPending.IsEmpty() && mGrownPlaces.IsEmpty() && mOtherCallers.IsEmpty() &&
      !mDroppedChanged) {
    return;
  }
  if (!NS_IsMainThread()) {
    RelayToParent();
    return;
  }
  nsPIDOMWindowInner* inner = mGlobal->GetAsInnerWindow();
  RefPtr<nsGlobalWindowInner> window =
      inner ? nsGlobalWindowInner::Cast(inner) : nullptr;
  RefPtr<Document> doc = window ? window->GetExtantDoc() : nullptr;
  if (!window || !doc || !window->IsCurrentInnerWindow()) {
    mDropped.mNoWindow += mPending.Length();
    mPending.Clear();
    TakeGrownCounts();
    mBytes = 0;
    ForgetPendingBytes();
    return;
  }
  if (!nsContentUtils::IsSafeToRunScript()) {
    // A queued microtask, never a script runner, which would run page
    // listeners inside the DOM call that blocked script.
    QueueFlush();
    return;
  }

  nsTArray<InputReportRecord> records = TakePending();
  const GrownCounts grown = TakeGrownCounts();
  mDroppedChanged = false;

  RefPtr<nsGlobalWindowInner> parent = ParentCopyTarget(doc);
  Dispatch(window, doc, records, grown, false);
  if (parent) {
    Dispatch(parent, doc, records, grown, true);
  }
}

void InputReportBuffer::Dispatch(nsGlobalWindowInner* aTarget,
                                 Document* aReaderDoc,
                                 const nsTArray<InputReportRecord>& aRecords,
                                 const GrownCounts& aGrown, bool aSubframe) {
  RefPtr<CustomEvent> event = NS_NewDOMCustomEvent(aTarget, nullptr, nullptr);
  {
    AutoJSAPI jsapi;
    if (!jsapi.Init(aTarget)) {
      CountLostBatch(aRecords.Length(), aSubframe);
      return;
    }
    JSContext* cx = jsapi.cx();
    JS::Rooted<JSObject*> detail(cx, NewNullProtoObject(cx));
    JS::Rooted<JSObject*> records(cx, JS::NewArrayObject(cx, 0));
    // Lists of their own, because a reader of |records| that does not know them
    // takes a throw for a read, and the missing key of a comparison of two
    // inputs for an empty constant.
    JS::Rooted<JSObject*> throws(cx, JS::NewArrayObject(cx, 0));
    // A page that hears messages gets an event for each, so what is seldom there
    // is only in the events that need it.
    const bool hasComparedInputs =
        std::any_of(aRecords.begin(), aRecords.end(),
                    [](const auto& record) { return record.IsOfTwoInputs(); });
    const bool hasSenderChecks = std::any_of(
        aRecords.begin(), aRecords.end(), [](const auto& record) {
          return record.mKind == InputReportKind::Sender;
        });
    JS::Rooted<JSObject*> comparedInputs(
        cx, hasComparedInputs ? JS::NewArrayObject(cx, 0) : nullptr);
    JS::Rooted<JSObject*> senderChecks(
        cx, hasSenderChecks ? JS::NewArrayObject(cx, 0) : nullptr);
    auto newListOf = [&](InputReportKind aKind) {
      const bool isNeeded = std::any_of(
          aRecords.begin(), aRecords.end(),
          [aKind](const auto& record) { return record.mKind == aKind; });
      return isNeeded ? JS::NewArrayObject(cx, 0) : nullptr;
    };
    JS::Rooted<JSObject*> undefinedLookups(
        cx, newListOf(InputReportKind::UndefinedLookup));
    JS::Rooted<JSObject*> clobbering(cx,
                                     newListOf(InputReportKind::Clobbering));
    JS::Rooted<JSObject*> workers(cx, JS::NewArrayObject(cx, 0));
    JS::Rooted<JSObject*> dropped(cx);
    if (!detail || !records || !throws || !workers ||
        (hasComparedInputs && !comparedInputs) ||
        (hasSenderChecks && !senderChecks) || JS_IsExceptionPending(cx)) {
      JS_ClearPendingException(cx);
      CountLostBatch(aRecords.Length(), aSubframe);
      return;
    }
    // Only the workers of this batch, indexed per batch.
    nsTArray<nsString> workerUrls;
    uint32_t recordCount = 0;
    uint32_t throwCount = 0;
    uint32_t comparedCount = 0;
    uint32_t senderCount = 0;
    uint32_t undefinedCount = 0;
    uint32_t clobberingCount = 0;
    for (uint32_t i = 0; i < aRecords.Length(); i++) {
      int32_t worker = -1;
      if (!aRecords[i].mWorkerUrl.IsEmpty()) {
        size_t index = workerUrls.IndexOf(aRecords[i].mWorkerUrl);
        if (index == workerUrls.NoIndex) {
          index = workerUrls.Length();
          workerUrls.AppendElement(aRecords[i].mWorkerUrl);
        }
        worker = int32_t(index);
      }
      JS::Rooted<JSObject*> record(cx);
      const bool isThrow = aRecords[i].mKind == InputReportKind::Throw;
      const bool isOfTwoInputs = aRecords[i].IsOfTwoInputs();
      const bool isSender = aRecords[i].mKind == InputReportKind::Sender;
      const bool isUndefined =
          aRecords[i].mKind == InputReportKind::UndefinedLookup;
      const bool isClobbering =
          aRecords[i].mKind == InputReportKind::Clobbering;
      JS::Handle<JSObject*> list = isThrow         ? throws
                                   : isOfTwoInputs ? comparedInputs
                                   : isSender      ? senderChecks
                                   : isUndefined   ? undefinedLookups
                                   : isClobbering  ? clobbering
                                                   : records;
      const uint32_t index = isThrow         ? throwCount++
                             : isOfTwoInputs ? comparedCount++
                             : isSender      ? senderCount++
                             : isUndefined   ? undefinedCount++
                             : isClobbering  ? clobberingCount++
                                             : recordCount++;
      if (!RecordToJS(cx, aRecords[i], worker, &record) ||
          !JS_DefineElement(cx, list, index, record, JSPROP_ENUMERATE)) {
        JS_ClearPendingException(cx);
        CountLostBatch(aRecords.Length(), aSubframe);
        return;
      }
    }
    for (uint32_t i = 0; i < workerUrls.Length(); i++) {
      JS::Rooted<JSObject*> worker(cx, NewNullProtoObject(cx));
      if (!worker || !DefineString(cx, worker, "worker_url", workerUrls[i]) ||
          !JS_DefineElement(cx, workers, i, worker, JSPROP_ENUMERATE)) {
        JS_ClearPendingException(cx);
        CountLostBatch(aRecords.Length(), aSubframe);
        return;
      }
    }
    nsString frameUrl;
    DocumentUrl(aReaderDoc, frameUrl);
    nsString pageUrl;
    PageUrl(aReaderDoc, pageUrl);
    if (!JS_DefineProperty(cx, detail, "records", records, JSPROP_ENUMERATE) ||
        !JS_DefineProperty(cx, detail, "throws", throws, JSPROP_ENUMERATE) ||
        (hasComparedInputs &&
         !JS_DefineProperty(cx, detail, "compared_inputs", comparedInputs,
                            JSPROP_ENUMERATE)) ||
        (hasSenderChecks &&
         !JS_DefineProperty(cx, detail, "sender_checks", senderChecks,
                            JSPROP_ENUMERATE)) ||
        (undefinedLookups &&
         !JS_DefineProperty(cx, detail, "undefined_property_lookups",
                            undefinedLookups, JSPROP_ENUMERATE)) ||
        (clobbering &&
         !JS_DefineProperty(cx, detail, "dom_clobbering_properties", clobbering,
                            JSPROP_ENUMERATE)) ||
        (!aGrown.mOtherNames.IsEmpty() &&
         !DefineCounts(cx, detail, "other_names", aGrown.mOtherNames)) ||
        (!aGrown.mOtherPlaces.IsEmpty() &&
         !DefineCounts(cx, detail, "other_places", aGrown.mOtherPlaces)) ||
        !DefineCounts(cx, detail, "counts", aGrown.mCounts) ||
        (!aGrown.mTimes.IsEmpty() && !DefineTimes(cx, detail, aGrown.mTimes)) ||
        !DefineCounts(cx, detail, "other_values", aGrown.mOthers) ||
        (!aGrown.mOtherKeys.IsEmpty() &&
         !DefineCounts(cx, detail, "other_keys", aGrown.mOtherKeys)) ||
        (!aGrown.mOtherInputs.IsEmpty() &&
         !DefineCounts(cx, detail, "other_inputs", aGrown.mOtherInputs)) ||
        (!aGrown.mOtherCallers.IsEmpty() &&
         !DefineOtherCallers(cx, detail, aGrown)) ||
        !DefineNumbered(cx, detail, "stacks", aGrown.mStacks.mStacks,
                        StackToJS) ||
        !DefineNumbered(cx, detail, "steps", aGrown.mStacks.mSteps, StepToJS) ||
        !DefineNumbered(cx, detail, "places", aGrown.mStacks.mPlaces,
                        PlaceToJS) ||
        !DroppedToJS(cx, mDropped, &dropped) ||
        !JS_DefineProperty(cx, detail, "dropped", dropped, JSPROP_ENUMERATE) ||
        !DefineString(cx, detail, "doc", DocId()) ||
        !DefineString(cx, detail, "frame_url", frameUrl) ||
        (pageUrl.IsVoid() ? !DefineNull(cx, detail, "page_url")
                          : !DefineString(cx, detail, "page_url", pageUrl)) ||
        !JS_DefineProperty(cx, detail, "workers", workers, JSPROP_ENUMERATE) ||
        !DefineBool(cx, detail, "subframe", aSubframe)) {
      JS_ClearPendingException(cx);
      CountLostBatch(aRecords.Length(), aSubframe);
      return;
    }
    JS::Rooted<JS::Value> detailValue(cx, JS::ObjectValue(*detail));
    event->InitCustomEvent(cx, u"__inputreport"_ns, true, false, detailValue);
    event->SetTrusted(true);
    // Foxhound: without the page taint API only the system group, which
    // privileged listeners join, gets the report.
    if (!StaticPrefs::javascript_options_tainting_page_api()) {
      event->WidgetEventPtr()->mFlags.mOnlySystemGroupDispatchInContent = true;
    }
  }
  JSContext* cx = danger::GetJSContext();
  JS::AutoTaintReportDispatch dispatching(cx);
  RefPtr<nsGlobalWindowInner> target = aTarget;
  EventDispatcher::DispatchDOMEvent(target, nullptr, event, nullptr, nullptr);
}

void InputReportBufferDeleter::operator()(InputReportBuffer* aBuffer) const {
  delete aBuffer;
}

InputReportBuffer* NewInputReportBuffer(nsIGlobalObject* aGlobal) {
  return new InputReportBuffer(aGlobal);
}

namespace {

// The global and the site of a read by page script, or nothing when the read
// is excluded.
struct Reader {
  RefPtr<nsIGlobalObject> mGlobal;
  JS::InputReadSite mSite;
  bool mHasInputUrl = false;
  nsString mInputUrl;
};

Maybe<Reader> FindReader(JSContext* aCx,
                         const JS::InputReadSite* aSite = nullptr) {
  if (!StaticPrefs::tainting_active() || !aCx ||
      JS::IsInTaintReportDispatch(aCx)) {
    return Nothing();
  }
  Reader reader;
  JS::InputReadSite& site = reader.mSite;
  if (aSite) {
    site = *aSite;
  } else if (!JS::GetInputReadSite(aCx, &site)) {
    return Nothing();
  }
  if (site.introducedByDebugger || !site.realm) {
    return Nothing();
  }
  if (nsContentUtils::ThreadsafeIsSystemCaller(aCx)) {
    return Nothing();
  }
  JS::Rooted<JSObject*> readerGlobalObject(
      aCx, JS::GetRealmGlobalOrNull(site.realm));
  if (!readerGlobalObject) {
    return Nothing();
  }
  // In a worker only the worker's own global reads as a page, never a worker
  // debugger's global or sandbox, where Playwright's worker code runs.
  if (!NS_IsMainThread() && !IsWorkerGlobal(readerGlobalObject)) {
    return Nothing();
  }
  if (NS_IsMainThread()) {
    // The reader's realm, not the realm the getter runs in: chrome code that
    // reads through a waived Xray runs the getter in the content realm. On
    // the main thread only a window reads as a page, never a sandbox.
    nsIPrincipal* principal =
        nsJSPrincipals::get(JS::GetRealmPrincipals(site.realm));
    if (!principal || principal->IsSystemPrincipal() ||
        principal->GetIsExpandedPrincipal() ||
        !xpc::WindowOrNull(readerGlobalObject)) {
      return Nothing();
    }
  }
  reader.mGlobal = xpc::NativeGlobal(readerGlobalObject);
  if (!reader.mGlobal || reader.mGlobal->IsDying()) {
    return Nothing();
  }
  // The document that owns the input, when the reader read another
  // document's input through a same-origin wrapper.
  if (NS_IsMainThread() && JS::CurrentGlobalOrNull(aCx)) {
    nsIGlobalObject* owner = xpc::CurrentNativeGlobal(aCx);
    if (owner && owner != reader.mGlobal && IsWindowGlobal(owner)) {
      DocumentUrl(owner->GetAsInnerWindow()->GetExtantDoc(),
                  reader.mInputUrl);
      reader.mHasInputUrl = true;
    }
  }
  return Some(std::move(reader));
}

bool LacksAttackerSource(const InputRead& aRead) {
  return aRead.mNeedsAttackerSource &&
         (!aRead.mTaintSources || aRead.mTaintSources->IsEmpty());
}

// Whether the key of a read, which its record would show, came out of a cookie.
bool AsksForNameOfCookie(const InputRead& aRead) {
  return IsOfCookie(aRead.mKey) || IsOfCookie(aRead.mKeyUTF8);
}

// Only the reads of the cookies themselves show their text, and no read of a
// text that the page made of one, as an item of the storage.
InputRead WithoutTextOfCookie(const InputRead& aRead) {
  InputRead read(aRead);
  if (strcmp(read.mSource, "document.cookie") != 0 &&
      strcmp(read.mSource, "cookieStore") != 0 &&
      (IsOfCookie(read.mValue) || IsOfCookie(read.mValueUTF8))) {
    read.mLastStep = LastStepOf(read);
    read.mValue = nullptr;
    read.mValueUTF8 = nullptr;
  }
  return read;
}

// Appends the names of the attacker and compare-only sources of a mask, as
// CollectSourceMask gives it.
void AppendSourceNames(uint32_t aMask, nsTArray<nsCString>& aSources) {
  for (size_t i = 0; i < std::size(kAttackerSources); ++i) {
    if ((aMask & (uint32_t{1} << i)) != 0u) {
      aSources.AppendElement(
          nsCString(kAttackerSources[i].data(), kAttackerSources[i].size()));
    }
  }
  if ((aMask & kCompareOnlySourceMask) != 0u) {
    for (std::string_view name : kCompareOnlySources) {
      aSources.AppendElement(nsCString(name.data(), name.size()));
    }
  }
}

}  // namespace

void ReportInputRead(const InputRead& aRead) {
  if (LacksAttackerSource(aRead) || AsksForNameOfCookie(aRead)) {
    return;
  }
  JSContext* cx = nsContentUtils::GetCurrentJSContext();
  Maybe<Reader> reader = FindReader(cx);
  if (!reader) {
    return;
  }
  reader->mGlobal->EnsureInputReports().Add(
      cx, WithoutTextOfCookie(aRead), reader->mSite,
      reader->mHasInputUrl ? &reader->mInputUrl : nullptr);
}

struct DeferredInputRead::Data {
  Reader mReader;
  nsCString mFilename;
  TaintLocation mLocation;
  CallersOfRead mCallers;
};

/* static */
already_AddRefed<DeferredInputRead> DeferredInputRead::Capture() {
  JSContext* cx = nsContentUtils::GetCurrentJSContext();
  Maybe<Reader> reader = FindReader(cx);
  if (!reader) {
    return nullptr;
  }
  auto data = MakeUnique<Data>();
  data->mReader = std::move(*reader);
  // The site's file name is only valid until the next GC.
  if (data->mReader.mSite.filename) {
    data->mFilename.Assign(data->mReader.mSite.filename);
  }
  data->mReader.mSite.filename = nullptr;
  data->mLocation = JS_GetTaintLocation(cx);
  data->mCallers = data->mReader.mGlobal->EnsureInputReports().FindCallers(
      cx, InputRead(), false);
  return do_AddRef(new DeferredInputRead(std::move(data)));
}

DeferredInputRead::DeferredInputRead(UniquePtr<Data>&& aData)
    : mData(std::move(aData)) {}

DeferredInputRead::~DeferredInputRead() = default;

void DeferredInputRead::Complete(const InputRead& aRead) {
  if (!InputReportsEnabled() || LacksAttackerSource(aRead) ||
      AsksForNameOfCookie(aRead) || mData->mReader.mGlobal->IsDying()) {
    return;
  }
  JS::InputReadSite site = mData->mReader.mSite;
  if (!mData->mFilename.IsEmpty()) {
    site.filename = mData->mFilename.get();
  }
  mData->mReader.mGlobal->EnsureInputReports().Add(
      nullptr, WithoutTextOfCookie(aRead), site,
      mData->mReader.mHasInputUrl ? &mData->mReader.mInputUrl : nullptr,
      &mData->mLocation, &mData->mCallers);
}

namespace {

template <typename T>
void ReportStringValueRead(const char* aSource, const T& aValue) {
  nsTArray<nsCString> sources;
  CollectAttackerSources(aValue.Taint(), sources);
  InputRead read;
  read.mSource = aSource;
  read.mOperation = "get";
  read.mPresent = !aValue.IsEmpty();
  if constexpr (std::is_same_v<T, nsAString>) {
    read.mValue = &aValue;
  } else {
    read.mValueUTF8 = &aValue;
  }
  read.mTaintSources = &sources;
  ReportInputRead(read);
}

}  // namespace

void ReportValueRead(const char* aSource, const nsAString& aValue) {
  ReportStringValueRead(aSource, aValue);
}

void ReportValueRead(const char* aSource, const nsACString& aValue) {
  ReportStringValueRead(aSource, aValue);
}

void ReportJSValueRead(JSContext* aCx, const char* aSource,
                       const char* aOperation, JS::Handle<JS::Value> aValue,
                       bool aPresent) {
  nsTArray<nsCString> sources;
  nsAutoJSString string;
  bool isString = aValue.isString();
  if (isString) {
    if (!string.init(aCx, aValue)) {
      JS_ClearPendingException(aCx);
      return;
    }
    CollectAttackerSources(string.Taint(), sources);
  }
  InputRead read;
  read.mSource = aSource;
  read.mOperation = aOperation;
  read.mPresent = aPresent;
  read.mValue = isString ? &string : nullptr;
  read.mValueTag = isString ? nullptr : ValueTag(aValue);
  read.mTaintSources = &sources;
  ReportInputRead(read);
}

void ReportURLRead(const char* aSource, const char* aOperation,
                   const nsACString& aValue, nsIURI* aURI) {
  nsTArray<nsCString> sources;
  CollectAttackerSources(aValue.Taint(), sources);
  if (sources.IsEmpty() && aURI) {
    nsAutoCString spec;
    if (NS_SUCCEEDED(aURI->GetSpec(spec))) {
      CollectAttackerSources(spec.Taint(), sources);
    }
    // The page's own origin has a source of its own (MarkTaintSourceAddress).
    const StringTaint& taint = aValue.Taint();
    if (!sources.IsEmpty() && taint.hasTaint() &&
        !strcmp(taint.begin()->flow().source().name(), "location.origin")) {
      sources.Clear();
      sources.AppendElement("location.origin"_ns);
    }
  }
  InputRead read;
  read.mSource = aSource;
  read.mOperation = aOperation;
  read.mPresent = !aValue.IsEmpty();
  read.mValueUTF8 = &aValue;
  read.mTaintSources = &sources;
  read.mNeedsAttackerSource = true;
  ReportInputRead(read);
}

void NoteMessageSender(BrowsingContext* aSender) {
  if (!NS_IsMainThread() ||
      !StaticPrefs::tainting_input_comparisons_enabled()) {
    return;
  }
  JSContext* cx = nsContentUtils::GetCurrentJSContext();
  Maybe<Reader> reader = FindReader(cx);
  if (!reader) {
    return;
  }
  RefPtr<nsIGlobalObject> global = reader->mGlobal;
  // A record tells whether it is of a later task, since a window means mostly
  // something else then: a page asks with window !== parent whether it is framed.
  if (global->EnsureInputReports().NoteSender(aSender->Id())) {
    nsContentUtils::RunInStableState(
        NS_NewRunnableFunction("dom::EndTaskOfMessageSenders", [global] {
          if (InputReportBuffer* buffer = global->GetInputReports()) {
            buffer->EndTaskOfSenders();
          }
        }));
  }
  JS::NoteMessageSourceRead(cx, reader->mSite.realm);
}

void ReportInvalidURL(const nsACString& aText) {
  if (!aText.Taint().hasTaint()) {
    return;
  }
  const uint32_t mask = CollectSourceMask(aText.Taint());
  const bool isSecret = (mask & kSecretAttackerSourceMask) != 0u;
  nsTArray<nsCString> sources;
  AppendSourceNames(mask, sources);
  // The same text as MSG_INVALID_URL gives the page.
  nsAutoCString error("TypeError"_ns);
  if (!isSecret) {
    error.AppendLiteral(": URL constructor: ");
    error.Append(aText);
    error.AppendLiteral(" is not a valid URL.");
  }
  InputRead read;
  read.mKind = InputReportKind::Throw;
  read.mSource = "string";
  read.mOperation = "URL";
  read.mPresent = true;
  read.mError = &error;
  read.mValueUTF8 = isSecret ? nullptr : &aText;
  read.mTaintSources = &sources;
  ReportInputRead(read);
}

namespace {

// The browsing context of an object that is a window, or null.
BrowsingContext* WindowOf(JSObject* aObject) {
  if (IsRemoteObjectProxy(aObject, prototypes::id::Window)) {
    return static_cast<BrowsingContext*>(
        RemoteObjectProxyBase::GetNative(aObject));
  }
  nsGlobalWindowInner* window = xpc::WindowOrNull(
      js::UncheckedUnwrap(aObject, /* stopAtWindowProxy = */ false));
  return window ? window->GetBrowsingContext() : nullptr;
}

}  // namespace

void NoteNameOfElement(JSContext* aCx, JS::Handle<JSObject*> aObject,
                       JS::Handle<jsid> aId, JS::Handle<JS::Value> aAnswer) {
  if (JS::GetClobberingLookupsEnabled() && Suppliers::Of(aObject).mElements &&
      aAnswer.isObject()) {
    JS::ReportFoundName(aCx, aObject, aId,
                        WindowOf(&aAnswer.toObject()) ? "frame" : "element");
  }
}

bool NoteAnswerOfNamedGetter(JSContext* cx, JS::Handle<JSObject*> proxy,
                             JS::Handle<jsid> id,
                             JS::Handle<JS::Value> answer) {
  NoteNameOfElement(cx, proxy, id, answer);
  return true;
}

bool NoteAnswerBehindNamedGetter(JSContext* cx, JS::Handle<JSObject*> proxy,
                                 JS::Handle<jsid> id) {
  if (JS::GetClobberingLookupsEnabled() && IsAnsweredByElements(proxy)) {
    JS::ReportFoundName(cx, proxy, id, nullptr);
  }
  return true;
}

bool NoteUndefinedName(JSContext* cx, JS::Handle<JSObject*> proxy,
                       JS::Handle<jsid> id) {
  if (JS::GetUndefinedLookupsEnabled() || JS::GetClobberingLookupsEnabled()) {
    JS::ReportUndefinedName(cx, proxy, id);
  }
  return true;
}

namespace {

// The member of a dictionary that a function of the browser reads now.
class MOZ_RAII AutoDictionaryRead {
 public:
  AutoDictionaryRead(JS::Handle<JSObject*> aObject, JS::Handle<jsid> aId,
                     const char* aType)
      : mObject(aObject), mId(aId), mType(aType), mOuter(sInnermost.get()) {
    sInnermost.set(this);
  }
  ~AutoDictionaryRead() { sInnermost.set(mOuter); }

  static bool Init() { return sInnermost.init(); }

  // The type when |aLookup| is this read, and not one of a getter that runs for
  // it, else null.
  static const char* TypeOf(const JS::NameLookup& aLookup) {
    const AutoDictionaryRead* read = sInnermost.get();
    return read && aLookup.object.isObject() &&
                   &aLookup.object.toObject() == read->mObject &&
                   aLookup.id == read->mId
               ? read->mType
               : nullptr;
  }

  // One call can read two dictionaries that have a member in common, as
  // element.animate({}, {}). So the type tells their lookups apart too.
  static uint64_t AddTypeTo(uint64_t aHash) {
    const AutoDictionaryRead* read = sInnermost.get();
    return read ? aHash ^ HashGeneric(read->mType) : aHash;
  }

 private:
  static MOZ_THREAD_LOCAL(const AutoDictionaryRead*) sInnermost;

  const JS::Handle<JSObject*> mObject;
  const JS::Handle<jsid> mId;
  const char* const mType;
  const AutoDictionaryRead* const mOuter;
};

MOZ_THREAD_LOCAL(const AutoDictionaryRead*) AutoDictionaryRead::sInnermost;

}  // namespace

bool GetRecordedDictionaryMember(JSContext* cx, JS::Handle<JSObject*> object,
                                 JS::Handle<jsid> id, const char* type,
                                 JS::MutableHandle<JS::Value> value) {
  AutoDictionaryRead reading(object, id, type);
  return JS_GetPropertyById(cx, object, id, value);
}

TaintReportIds NextTaintReportIds(nsIGlobalObject* aGlobal, double aSeq) {
  return {aGlobal->EnsureInputReports().DocId(),
          aSeq != 0 ? aSeq : double(NextTaintNumber())};
}

void AddReflectionRecord(nsIGlobalObject* aGlobal,
                         const ReflectionRecord& aRecord, uint32_t aCount) {
  if (aGlobal && aCount > 0 && InputReportsEnabled()) {
    aGlobal->EnsureInputReports().AddReflection(aRecord, aCount);
  }
}

void AddReflectionDrops(nsIGlobalObject* aGlobal,
                        const ReflectionDrops& aDrops) {
  if (aGlobal && !aDrops.IsEmpty() && InputReportsEnabled()) {
    aGlobal->EnsureInputReports().AddReflectionDrops(aDrops);
  }
}

void AddStoredInputDrops(nsIGlobalObject* aGlobal, uint32_t aValues) {
  if (aGlobal && aValues > 0 && InputReportsEnabled()) {
    aGlobal->EnsureInputReports().AddStoredInputDrops(aValues);
  }
}

void FlushInputReports(nsIGlobalObject* aGlobal) {
  if (!aGlobal) {
    return;
  }
  if (InputReportBuffer* buffer = aGlobal->GetInputReports()) {
    buffer->Flush();
    return;
  }
  if (!InputReportsEnabled()) {
    return;
  }
  JSObject* global = aGlobal->GetGlobalJSObjectPreserveColor();
  if (!global) {
    return;
  }
  JS::Zone* zone = JS::GetObjectZone(global);
  if (NS_IsMainThread()) {
    nsPIDOMWindowInner* inner = aGlobal->GetAsInnerWindow();
    nsIPrincipal* principal = aGlobal->PrincipalOrNull();
    if (!inner || !inner->GetExtantDoc() || !inner->IsCurrentInnerWindow() ||
        !principal || principal->IsSystemPrincipal() ||
        principal->GetIsExpandedPrincipal()) {
      return;
    }
  } else if (!IsWorkerGlobal(global)) {
    return;
  }
  const uint32_t marks = JS::TakeDroppedZoneMarkCount(zone);
  const uint32_t fullNames = JS::TakeFullInputNamesCount(zone);
  if (marks == 0 && fullNames == 0) {
    return;
  }
  InputReportBuffer& buffer = aGlobal->EnsureInputReports();
  buffer.AddZoneDrops(marks, fullNames);
  buffer.Flush();
}

namespace {

// What a window is to the reader, the first word that fits. A page that nobody
// frames is its own parent and top.
const char* RelationTo(BrowsingContext* aReader, BrowsingContext* aWindow) {
  if (!aWindow) {
    return "other";
  }
  if (aWindow == aReader) {
    return "self";
  }
  if (aWindow == aReader->GetParent()) {
    return "parent";
  }
  RefPtr<BrowsingContext> opener = aReader->GetOpener();
  if (aWindow == opener) {
    return "opener";
  }
  if (aWindow == aReader->Top()) {
    return "top";
  }
  return aWindow->GetParent() == aReader ? "frame" : "other";
}

void ReportSenderCheck(JSContext* aCx, const JS::InputRecord& aRecord) {
  nsGlobalWindowInner* window =
      NS_IsMainThread() ? xpc::CurrentWindowOrNull(aCx) : nullptr;
  if (!window || !window->GetBrowsingContext() || !window->GetInputReports() ||
      !window->GetInputReports()->HasSenders()) {
    return;
  }
  InputReportBuffer& buffer = *window->GetInputReports();
  BrowsingContext* leftWindow = WindowOf(*aRecord.leftObject);
  BrowsingContext* rightWindow = WindowOf(*aRecord.rightObject);
  const uint64_t leftId = leftWindow ? leftWindow->Id() : 0;
  const uint64_t rightId = rightWindow ? rightWindow->Id() : 0;
  Maybe<InputReportBuffer::FoundSender> found =
      buffer.FindSender(leftId, rightId);
  if (!found) {
    return;
  }
  RefPtr<BrowsingContext> own = window->GetBrowsingContext();
  RefPtr<BrowsingContext> sender = found->mIsSecond ? rightWindow : leftWindow;
  RefPtr<BrowsingContext> compared =
      found->mIsSecond ? leftWindow : rightWindow;
  // A page can hold many frames, so the record tells which one it was, by the
  // attributes that the page gave it, but shows no text of a cookie.
  nsString frameName;
  nsString frameSrc;
  Element* element = compared && compared->GetParent() == own
                         ? compared->GetEmbedderElement()
                         : nullptr;
  if (element) {
    auto attribute = [element](const nsAtom* aName, nsString& aOut) {
      element->GetAttr(aName, aOut, /* doTainting = */ false);
      if ((CollectAttackerSourceMask(aOut.Taint()) &
           kSecretAttackerSourceMask) != 0u) {
        aOut.Truncate();
      }
      aOut.AssignTaint(EmptyTaint);
    };
    attribute(nsGkAtoms::name, frameName);
    attribute(nsGkAtoms::src, frameSrc);
  }

  RecentPlace check;
  check.mOperation = aRecord.operation;
  check.mSourceId = uint32_t(aRecord.place >> 32);
  check.mSourceStart = uint32_t(aRecord.place);
  // A window keeps its id when the page takes its opener away, which the record
  // tells.
  check.mKey = HashGeneric(leftId, rightId, found->mIsSecond,
                           found->mIsOfThisTask, own->GetOpenerId());
  check.mPresent = aRecord.present;
  if (aRecord.place != 0 &&
      buffer.CountRepeatedCheck(aCx, check, frameName, frameSrc)) {
    return;
  }
  Maybe<Reader> reader = FindReader(aCx);
  if (!reader || reader->mGlobal != window) {
    return;
  }
  nsDependentCString key(RelationTo(own, compared));

  InputRead read;
  read.mKind = InputReportKind::Sender;
  read.mSource = aRecord.source;
  read.mOperation = aRecord.operation;
  read.mPresent = aRecord.present;
  read.mKeyUTF8 = &key;
  read.mNeedleType = "window";
  read.mValueTag = RelationTo(own, sender);
  read.mIsOfLaterTask = !found->mIsOfThisTask;
  if (aRecord.place != 0) {
    read.mWindowCheck = &check;
  }
  nsTArray<nsCString> sources;
  sources.AppendElement("MessageEvent.source"_ns);
  read.mTaintSources = &sources;
  if (element && key.EqualsLiteral("frame")) {
    read.mFrameName = &frameName;
    read.mFrameSrc = &frameSrc;
  }
  buffer.Add(aCx, read, reader->mSite,
             reader->mHasInputUrl ? &reader->mInputUrl : nullptr);
}

void ReportEngineRecord(JSContext* aCx, const JS::InputRecord& aRecord) {
  if (!InputReportsEnabled()) {
    return;
  }
  if (aRecord.leftObject) {
    ReportSenderCheck(aCx, aRecord);
    return;
  }
  InputRead read;
  if (aRecord.kind && strcmp(aRecord.kind, "property") == 0) {
    read.mKind = InputReportKind::Property;
  } else if (aRecord.kind && strcmp(aRecord.kind, "enumerate") == 0) {
    read.mKind = InputReportKind::Enumerate;
  } else if (aRecord.kind && strcmp(aRecord.kind, "compare") == 0) {
    read.mKind = InputReportKind::Compare;
    read.mCompare = &aRecord;
  } else if (aRecord.kind && strcmp(aRecord.kind, "lookup") == 0) {
    read.mKind = InputReportKind::Lookup;
    read.mLookup = &aRecord;
  } else if (aRecord.kind && strcmp(aRecord.kind, "throw") == 0) {
    read.mKind = InputReportKind::Throw;
  }
  const bool isOfInput = read.mCompare || read.mLookup;
  const bool isProperty = read.mKind == InputReportKind::Property;
  read.mPresent = aRecord.present;
  read.mPosition = aRecord.position;
  read.mTaint = aRecord.taint;
  read.mOtherTaint = aRecord.otherTaint;
  read.mTextLength = aRecord.textLength;
  read.mOtherTextLength = aRecord.otherTextLength;
  read.mLastStep = aRecord.lastStep;
  read.mSenders = aRecord.senders;
  read.mObjectFlow = aRecord.objectFlow;
  // The excerpt of a compare or lookup record is the input, found or not.
  if ((aRecord.present || isOfInput) &&
      (aRecord.taintSourceMask & kSecretAttackerSourceMask) == 0u) {
    if (aRecord.value) {
      read.mValueHash = Some(aRecord.valueHash);
    } else {
      read.mValueTag = aRecord.valueTag;
    }
  }
  // What a busy place only counts needs no more than that. The flags of a pattern
  // and the type of a number are part of a place too, and too seldom to look for.
  Maybe<Reader> reader;
  if (isOfInput || isProperty) {
    reader = FindReader(aCx, aRecord.site);
    if (!reader) {
      return;
    }
    if (!aRecord.flags && !aRecord.needleType) {
      read.mRepeats = &aRecord;
    }
    InputReportBuffer& buffer = reader->mGlobal->EnsureInputReports();
    if ((read.mRepeats &&
         buffer.CountRecent(aCx, aRecord, read, reader->mSite)) ||
        (read.mCompare && buffer.CountAtFullPlace(aRecord, reader->mSite))) {
      return;
    }
  }
  read.mSource = aRecord.source;
  read.mOperation = aRecord.operation;
  nsString key;
  if (aRecord.hasKey) {
    key.Assign(aRecord.key, aRecord.keyLength);
    read.mKey = &key;
  }
  read.mMarkId = aRecord.markId;
  read.mVia = aRecord.via;
  read.mInputNames = aRecord.inputNames;
  read.mFlags = aRecord.flags;
  read.mNeedleType = aRecord.needleType;
  nsDependentCString error(aRecord.error ? aRecord.error : "");
  if (aRecord.error) {
    read.mError = &error;
  }
  // A compare or lookup record of a compare-only input lists that source, so
  // that it does not count as lacking an attacker source.
  nsTArray<nsCString> sources;
  AppendSourceNames(aRecord.taintSourceMask | aRecord.compareOnlySourceMask,
                    sources);
  read.mTaintSources = &sources;
  nsTArray<nsCString> otherSources;
  AppendSourceNames(aRecord.otherSourceMask, otherSources);
  read.mOtherSources = &otherSources;
  nsString otherValue;
  if (aRecord.otherValue) {
    otherValue.Assign(aRecord.otherValue, aRecord.otherValueLength);
    read.mOtherValue = &otherValue;
    read.mOtherValueBegin = aRecord.otherValueBegin;
  }
  read.mNeedsAttackerSource = isOfInput || isProperty;
  read.mCookieInput = isOfInput && IsCookieInput(aRecord);
  nsString value;
  if (read.mValueHash) {
    value.Assign(aRecord.value, aRecord.valueLength);
    read.mValue = &value;
    read.mValueBegin = aRecord.valueBegin;
  }
  if (LacksAttackerSource(read)) {
    return;
  }
  if (!reader) {
    reader = FindReader(aCx, aRecord.site);
  }
  if (!reader) {
    return;
  }
  InputReportBuffer& buffer = reader->mGlobal->EnsureInputReports();
  if (JSObject* global = JS::CurrentGlobalOrNull(aCx)) {
    buffer.NoteZoneMarkDrops(JS::GetObjectZone(global));
  }
  buffer.Add(aCx, read, reader->mSite,
             reader->mHasInputUrl ? &reader->mInputUrl : nullptr);
}

void ReportNameLookup(JSContext* aCx, const JS::NameLookup& aLookup) {
  if (!InputReportsEnabled()) {
    return;
  }
  const Suppliers suppliers = aLookup.object.isObject()
                                  ? Suppliers::Of(&aLookup.object.toObject())
                                  : Suppliers();
  if (!suppliers.mElements && !JS::GetUndefinedLookupsEnabled()) {
    return;
  }
  if (Maybe<Reader> reader = FindReader(aCx, &aLookup.site)) {
    InputReportBuffer& buffer = reader->mGlobal->EnsureInputReports();
    buffer.NoteNameLookup(AutoDictionaryRead::AddTypeTo(aLookup.hash));
    buffer.AddNameLookup(aCx, aLookup, suppliers,
                         aLookup.options ? aLookup.options
                                         : AutoDictionaryRead::TypeOf(aLookup));
  }
}

bool KnowsNameLookup(JSContext* aCx, JS::Realm* aReader, uint64_t aHash) {
  JSObject* object = JS::GetRealmGlobalOrNull(aReader);
  nsIGlobalObject* global = object ? xpc::NativeGlobal(object) : nullptr;
  InputReportBuffer* buffer = global ? global->GetInputReports() : nullptr;
  return buffer &&
         buffer->KnowsNameLookup(AutoDictionaryRead::AddTypeTo(aHash));
}

const JS::InputReportCallbacks kInputReportCallbacks = {
    ReportEngineRecord, SendTaintReport, ReportNameLookup, KnowsNameLookup,
    IsAnsweredByElements};

constexpr const char* kInputObjectsPrefs[] = {
    "tainting.active",
    "tainting.input_report.enabled",
    "tainting.input_objects.enabled",
    "tainting.input_comparisons.enabled",
    "tainting.input_comparisons.cookies",
    "tainting.input_lookups.enabled",
    "tainting.undefined_property_lookups.enabled",
    "tainting.dom_clobbering_properties.enabled",
};

bool EffectiveInputObjectsEnabled() {
  return StaticPrefs::tainting_active() &&
         StaticPrefs::tainting_input_report_enabled() &&
         StaticPrefs::tainting_input_objects_enabled();
}

bool EffectiveInputComparisonsEnabled() {
  return StaticPrefs::tainting_active() &&
         StaticPrefs::tainting_input_report_enabled() &&
         StaticPrefs::tainting_input_comparisons_enabled();
}

bool EffectiveInputLookupsEnabled() {
  return StaticPrefs::tainting_active() &&
         StaticPrefs::tainting_input_report_enabled() &&
         StaticPrefs::tainting_input_lookups_enabled();
}

bool EffectiveUndefinedLookupsEnabled() {
  return StaticPrefs::tainting_active() &&
         StaticPrefs::tainting_input_report_enabled() &&
         StaticPrefs::tainting_undefined_property_lookups_enabled();
}

bool EffectiveClobberingLookupsEnabled() {
  return StaticPrefs::tainting_active() &&
         StaticPrefs::tainting_input_report_enabled() &&
         StaticPrefs::tainting_dom_clobbering_properties_enabled();
}

// Turning one of them on discards JIT code compiled without its checks.
void OnInputObjectsPrefChanged(const char* /* aPref */, void* aClosure) {
  MOZ_ASSERT(NS_IsMainThread());
  bool wasEnabled = JS::GetInputObjectsEnabled();
  bool nowEnabled = EffectiveInputObjectsEnabled();
  JS::SetInputObjectsEnabled(nowEnabled);
  bool wasComparing = JS::GetInputComparisonsEnabled();
  bool nowComparing = EffectiveInputComparisonsEnabled();
  JS::SetInputComparisonsEnabled(nowComparing);
  bool wasLookingUp = JS::GetInputLookupsEnabled();
  bool nowLookingUp = EffectiveInputLookupsEnabled();
  JS::SetInputLookupsEnabled(nowLookingUp);
  JS::SetInputCompareCookies(StaticPrefs::tainting_input_comparisons_cookies());
  bool wasUndefined = JS::GetUndefinedLookupsEnabled();
  bool nowUndefined = EffectiveUndefinedLookupsEnabled();
  JS::SetUndefinedLookupsEnabled(nowUndefined);
  bool wasClobbering = JS::GetClobberingLookupsEnabled();
  bool nowClobbering = EffectiveClobberingLookupsEnabled();
  JS::SetClobberingLookupsEnabled(nowClobbering);
  if ((!wasEnabled && nowEnabled) || (!wasComparing && nowComparing) ||
      (!wasLookingUp && nowLookingUp) || (!wasUndefined && nowUndefined) ||
      (!wasClobbering && nowClobbering)) {
    if (auto* cx = static_cast<JSContext*>(aClosure)) {
      JS::FlushJITAndCachesForInputObjects(cx);
    }
    if (auto* rts = workerinternals::RuntimeService::GetService()) {
      rts->FlushJITAndCachesForInputObjectsAllWorkers();
    }
  }
}

constexpr const char* kCanaryPrefs[] = {
    "tainting.active",
    "tainting.source.canary",
};

void OnCanaryPrefChanged(const char* /* aPref */, void* /* aClosure */) {
  JS::SetTaintCanaryFallback(StaticPrefs::tainting_active() &&
                             StaticPrefs::tainting_source_canary());
}

}  // namespace

void InstallInputReportCallbacks(JSContext* aCx) {
  JS::SetInputReportCallbacks(aCx, &kInputReportCallbacks);
  if (NS_IsMainThread()) {
    MOZ_ALWAYS_TRUE(AutoDictionaryRead::Init());
    JS::SetInputObjectsEnabled(EffectiveInputObjectsEnabled());
    JS::SetInputComparisonsEnabled(EffectiveInputComparisonsEnabled());
    JS::SetInputLookupsEnabled(EffectiveInputLookupsEnabled());
    JS::SetUndefinedLookupsEnabled(EffectiveUndefinedLookupsEnabled());
    JS::SetClobberingLookupsEnabled(EffectiveClobberingLookupsEnabled());
    JS::SetInputCompareCookies(
        StaticPrefs::tainting_input_comparisons_cookies());
    for (const char* pref : kInputObjectsPrefs) {
      Preferences::RegisterCallback(OnInputObjectsPrefChanged,
                                    nsDependentCString(pref), aCx);
    }
    // Set before any worker starts, as the main context comes first.
    JS::SetTaintSinkActiveCallback(IsTaintSinkActive);
    OnCanaryPrefChanged(nullptr, nullptr);
    for (const char* pref : kCanaryPrefs) {
      Preferences::RegisterCallback(OnCanaryPrefChanged,
                                    nsDependentCString(pref));
    }
  }
}

void UninstallInputReportCallbacks(JSContext* aCx) {
  if (NS_IsMainThread()) {
    for (const char* pref : kInputObjectsPrefs) {
      Preferences::UnregisterCallback(OnInputObjectsPrefChanged,
                                      nsDependentCString(pref), aCx);
    }
    for (const char* pref : kCanaryPrefs) {
      Preferences::UnregisterCallback(OnCanaryPrefChanged,
                                      nsDependentCString(pref));
    }
  }
}

}  // namespace mozilla::dom
