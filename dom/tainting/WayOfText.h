/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_WayOfText_h
#define mozilla_dom_WayOfText_h

#include "Taint.h"
#include "mozilla/FunctionRef.h"
#include "mozilla/Maybe.h"
#include "nsString.h"
#include "nsTArray.h"
#include "nsTHashSet.h"

namespace mozilla::dom {

// A good hash of a number. A sum of these tells which numbers are in it.
uint64_t MixBits(uint64_t aValue);

// How a text was made: the expressions of the code that it came through, back
// to its sources (taint/docs/InputReports.md, "How a text was made"). An
// expression is an operation at a place in the code. It stands here once,
// however often it ran, so a way is never longer than the code.
class WayOfText {
 public:
  // Where a text stood in the one that came out of a step, from |mBegin| to
  // before |mEnd|, when only cuts and joins lie between. |mRun| is the number
  // of the run that gave that one.
  struct Place {
    uint32_t mStep;
    uint32_t mRun;
    uint32_t mBegin;
    uint32_t mEnd;
    bool operator==(const Place&) const = default;
  };

  // The place that each flow shows, or nothing when they differ.
  class PlaceOfAll {
   public:
    void Add(const Maybe<Place>& aPlace);
    const Maybe<Place>& Get() const { return mPlace; }

   private:
    Maybe<Place> mPlace;
    bool mIsNoted = false;
  };

  class Step {
   public:
    explicit Step(const TaintOperation& aOperation);

    // The newest run, as far as the text shows.
    const TaintOperation& Operation() const { return *mNewest; }
    bool HasSeveralRuns() const { return !mRuns.IsEmpty(); }
    // The numbers of the oldest and the newest run.
    uint32_t FirstRun() const { return mFirstRun; }
    uint32_t LastRun() const { return mLastRun; }
    // Tells which runs these are, in any order.
    uint64_t HashOfRuns() const { return mHashOfRuns; }
    // The names by which it read, the oldest run first. All other steps have
    // none: their arguments are the texts of other operands, one of which can
    // be a cookie.
    nsTArray<nsString> Names() const;
    // The steps before it, by their index in the way.
    const nsTArray<uint32_t>& After() const { return mAfter; }
    // Whether steps between are left out.
    bool IsAfterGap() const { return mIsAfterGap; }
    // Whether a run stands for all further rounds of a loop too.
    bool Repeats() const { return mRepeats; }

   private:
    friend class WayOfText;

    void AddRun(const TaintOperation& aOperation);

    const TaintOperation* mNewest;
    uint32_t mFirstRun;
    uint32_t mLastRun;
    uint64_t mHashOfRuns = 0;
    // The numbers of the runs, when there are several.
    nsTHashSet<uint32_t> mRuns;
    // Of runs that read by a name, those runs.
    nsTArray<const TaintOperation*> mNamed;
    nsTArray<uint32_t> mAfter;
    PlaceOfAll mFrom;
    // The last branch that went through it.
    uint32_t mLastBranch = 0;
    bool mIsAfterGap = false;
    bool mRepeats = false;
  };

  // |aLength| is that of the text, or 0 when nobody knows it, and |aLastStep|
  // the number of the last step of |aTaint|, whose way comes first. |aMayGoOn|
  // is asked before each node of a flow.
  WayOfText(const StringTaint& aTaint, uint32_t aLength, uint32_t aLastStep,
            FunctionRef<bool(size_t aLooked)> aMayGoOn);

  // The first one made the text, if anybody knows it.
  const nsTArray<Step>& Steps() const { return mSteps; }
  // The last step of each part, each once by its index, or kNone for a part
  // whose steps nobody here knows. There are several when the browser joined
  // the text without a step.
  static constexpr uint32_t kNone = UINT32_MAX;
  const nsTArray<uint32_t>& Tops() const { return mTops; }
  // Whether all flows were looked at to their end.
  bool IsWhole() const { return mIsWhole; }
  // Where the text was cut out.
  Maybe<Place> From() const { return PlaceOf(kText); }
  // Where the text was cut out that a step worked on.
  Maybe<Place> FromOf(uint32_t aStep) const { return PlaceOf(aStep); }

 private:
  static constexpr uint32_t kText = UINT32_MAX - 1;
  // No text needs as many. More of them would take long to put in order.
  static constexpr uint32_t kMostSteps = 512;

  // The cuts and joins on the way down from a text to the last other step.
  struct Cuts {
    // The step that worked on the text, or kText.
    uint32_t mOf = kText;
    // How long the text is that the next step gave, or 0 when nobody knows.
    // Then no place is known either.
    uint32_t mLength = 0;
    uint32_t mBegin = 0;
    uint32_t mEnd = 0;
    bool mIsCut = false;
    bool mIsKnown = true;

    void AddCut(const TaintPart& aPart);
    void AddJoin(const TaintPart& aPart);
    // Whether the text stood in that of |aNode|, the last other step.
    bool IsPlaceIn(const TaintNode& aNode) const;
  };
  // A run that a flow went through, by its operation, and its step.
  struct Passed {
    const TaintOperation* mRun = nullptr;
    uint32_t mIndex = 0;
  };
  // Where a walk through a flow stands.
  struct Walk {
    // How many steps it went through.
    uint32_t mDepth = 0;
    // The last step, which came after those that follow, or kNone.
    uint32_t mLater = kNone;
    bool mIsAfterGap = false;
    Cuts mCuts;
  };

  bool AddFlow(const TaintFlow& aFlow, FunctionRef<bool(size_t)> aMayGoOn);
  // Returns false when the way has too many steps.
  bool AddNode(const TaintNode& aNode, Walk& aWalk);
  void AddMove(const TaintNode& aNode, uint32_t aIndex, Walk& aWalk);
  void AddTop(uint32_t aStep);
  // Counts the run too, unless it was counted before.
  uint32_t IndexOfRun(const TaintOperation& aOperation, uint32_t aDepth);
  uint32_t IndexOf(const TaintOperation& aOperation);
  // Returns false when |aBefore| comes after |aLater| too: two texts came
  // through the same expressions in another order. What is before that one is
  // then said to be before |aLater|, with a gap.
  bool AddOrder(uint32_t aLater, uint32_t aBefore);
  bool LeadsTo(uint32_t aLater, uint32_t aBefore) const;
  void AddPlace(uint32_t aOf, const Maybe<Place>& aPlace);
  Maybe<Place> PlaceOf(uint32_t aOf) const;

  nsTArray<Step> mSteps;
  nsTArray<uint32_t> mTops;
  // The runs of the flows before, by the depth at which they stood last.
  nsTArray<Passed> mPassed;
  PlaceOfAll mFrom;
  const uint32_t mLength;
  size_t mLooked = 0;
  uint32_t mBranch = 0;
  bool mIsWhole = true;
};

}  // namespace mozilla::dom

#endif  // mozilla_dom_WayOfText_h
