/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "WayOfText.h"

#include <algorithm>
#include <bitset>
#include <string_view>
#include <utility>

namespace mozilla::dom {

namespace {

// A step lists the names of so many runs.
constexpr size_t kMostNames = 32;

// Whether it reads a part of a text by a name that may be told.
bool IsReadByName(const TaintOperation& aOperation) {
  const std::string_view name(aOperation.name());
  return !aOperation.hidesArguments() &&
         (name == "JSON.parse" || name == "URLSearchParams.get" ||
          name == "URLSearchParams.getAll");
}

// A read of the page's own address has two sources, and this one stands for the
// origin, which nobody else can fill.
bool IsOwnOrigin(const TaintOperation& aOperation) {
  return aOperation.isSource() &&
         std::string_view(aOperation.name()) == "location.origin";
}

// The number of the last step that made the text of a flow. A call that got the
// text as an argument names the last step of the whole text, of any flow.
uint32_t NumberOfOwnLastStep(const TaintFlow& aFlow) {
  for (const TaintNode& node : aFlow) {
    const TaintOperation& operation = node.operation();
    if (operation.number() == operation.numberOfText() &&
        !operation.isOfParsedNames()) {
      return operation.number();
    }
  }
  return 0;
}

}  // namespace

uint64_t MixBits(uint64_t aValue) {
  uint64_t hash = aValue + 0x9e3779b97f4a7c15u;
  hash = (hash ^ (hash >> 30)) * 0xbf58476d1ce4e5b9u;
  hash = (hash ^ (hash >> 27)) * 0x94d049bb133111ebu;
  return hash ^ (hash >> 31);
}

WayOfText::Step::Step(const TaintOperation& aOperation)
    : mNewest(&aOperation),
      mFirstRun(aOperation.number()),
      mLastRun(aOperation.number()) {}

void WayOfText::Step::AddRun(const TaintOperation& aOperation) {
  const uint32_t number = aOperation.number();
  if (mHashOfRuns != 0) {
    if (mRuns.IsEmpty() && number == mFirstRun) {
      return;
    }
    if (mRuns.IsEmpty()) {
      mRuns.Insert(mFirstRun);
    }
    if (!mRuns.EnsureInserted(number)) {
      return;
    }
  }
  mFirstRun = std::min(mFirstRun, number);
  mLastRun = std::max(mLastRun, number);
  mHashOfRuns += MixBits(number);
  if (IsReadByName(aOperation) && mNamed.Length() < kMostNames) {
    mNamed.AppendElement(&aOperation);
  }
}

nsTArray<nsString> WayOfText::Step::Names() const {
  nsTArray<const TaintOperation*> named = mNamed.Clone();
  std::sort(named.begin(), named.end(),
            [](const auto* aOne, const auto* aOther) {
              return aOne->number() < aOther->number();
            });
  nsTArray<nsString> names;
  for (const TaintOperation* run : named) {
    for (const std::u16string& argument : run->arguments()) {
      // One that was cut has a null character behind it.
      const nsDependentString name(argument.c_str());
      if (!names.Contains(name)) {
        names.AppendElement(name);
      }
    }
  }
  return names;
}

WayOfText::WayOfText(const StringTaint& aTaint, uint32_t aLength,
                     uint32_t aLastStep, FunctionRef<bool(size_t)> aMayGoOn)
    : mLength(aLength) {
  const auto newest =
      std::find_if(aTaint.begin(), aTaint.end(), [&](const auto& aRange) {
        return NumberOfOwnLastStep(aRange.flow()) == aLastStep;
      });
  if (newest != aTaint.end()) {
    mIsWhole = AddFlow(newest->flow(), aMayGoOn);
  }
  const TaintNode* before = nullptr;
  for (const TaintRange& range : aTaint) {
    if (!mIsWhole) {
      return;
    }
    const TaintNode* head = range.flow().head();
    if (std::exchange(before, head) != head &&
        (newest == aTaint.end() || head != newest->flow().head())) {
      mIsWhole = AddFlow(range.flow(), aMayGoOn);
    }
  }
}

bool WayOfText::AddFlow(const TaintFlow& aFlow,
                        FunctionRef<bool(size_t)> aMayGoOn) {
  Walk walk;
  walk.mCuts = Cuts{kText, mLength};
  // The steps on top of the flows of other texts that are open.
  AutoTArray<uint32_t, 4> tops;
  // The newest one, which is of both flows when no step stands on top of them.
  uint32_t first = kNone;
  // Nobody knows the numbers of the steps that ran elsewhere.
  bool isElsewhere = false;
  // What stands behind is missing then.
  const auto stop = [&] {
    if (walk.mLater != kNone) {
      mSteps[walk.mLater].mIsAfterGap = true;
    }
    return false;
  };
  mBranch++;
  for (const TaintNode& node : aFlow) {
    if (!aMayGoOn(mLooked++)) {
      return stop();
    }
    for (uint32_t ends = node.endsOthers(); ends > 0; ends--) {
      tops.AppendElement(walk.mLater);
      // Two texts are before that step.
      walk.mCuts.mIsKnown = false;
    }
    const TaintOperation& operation = node.operation();
    if (operation.number() == 0 && !isElsewhere) {
      isElsewhere = true;
      AddPlace(walk.mCuts.mOf, Nothing());
      if (walk.mLater != kNone) {
        mSteps[walk.mLater].mIsAfterGap = true;
      }
    }
    // The others left the text as it was.
    if (!isElsewhere && operation.number() == operation.numberOfText() &&
        !operation.isOfParsedNames()) {
      if (!AddNode(node, walk)) {
        return stop();
      }
      if (first == kNone) {
        first = walk.mLater;
        AddTop(first);
      }
    }
    walk.mIsAfterGap |= node.isAfterGap();
    const uint32_t begins = node.beginsOthers();
    if (begins == 0) {
      continue;
    }
    // A node has no room for more than the most, so then all can begin there.
    // What is behind is before the newest step in any case.
    uint32_t top = kNone;
    if (begins < TaintNode::kMostOthers && begins <= tops.Length()) {
      top = tops[tops.Length() - begins];
      tops.TruncateLength(tops.Length() - begins);
    } else {
      tops.Clear();
    }
    walk.mLater = top == kNone ? first : top;
    walk.mIsAfterGap = node.isAfterGap();
    walk.mCuts = Cuts();
    walk.mCuts.mOf = walk.mLater == kNone ? kText : walk.mLater;
    walk.mCuts.mIsKnown = false;
    isElsewhere = false;
    mBranch++;
  }
  if (first == kNone) {
    AddTop(kNone);
  }
  return true;
}

bool WayOfText::AddNode(const TaintNode& aNode, Walk& aWalk) {
  const TaintOperation& operation = aNode.operation();
  const uint32_t index = IndexOfRun(operation, aWalk.mDepth++);
  if (index == kNone) {
    return false;
  }
  AddMove(aNode, index, aWalk);
  Step& step = mSteps[index];
  step.mRepeats |= aNode.repeats();
  if (aWalk.mLater != kNone) {
    mSteps[aWalk.mLater].mIsAfterGap |= aWalk.mIsAfterGap;
  }
  aWalk.mIsAfterGap = false;
  // What comes before an older run of a step that this branch went through
  // comes before the whole step.
  if (std::exchange(step.mLastBranch, mBranch) == mBranch) {
    return true;
  }
  if (aWalk.mLater == kNone || AddOrder(aWalk.mLater, index)) {
    aWalk.mLater = index;
  } else {
    mSteps[aWalk.mLater].mIsAfterGap = true;
  }
  return true;
}

void WayOfText::Cuts::AddCut(const TaintPart& aPart) {
  const uint32_t length = aPart.end - aPart.begin;
  // A character that was taken by its index, as |text[5]|, leaves no step. Then
  // the text is not as long as the last known cut made it.
  mIsKnown &= mLength == length;
  mEnd = aPart.begin + (mIsCut ? mEnd : length);
  mBegin = aPart.begin + (mIsCut ? mBegin : 0);
  mLength = aPart.whole;
  mIsCut = true;
}

void WayOfText::Cuts::AddJoin(const TaintPart& aPart) {
  // The text has to be in one of the joined ones.
  mIsKnown &= mIsCut && mLength == aPart.whole && mBegin >= aPart.begin &&
              mEnd <= aPart.end;
  mBegin -= aPart.begin;
  mEnd -= aPart.begin;
  mLength = aPart.end - aPart.begin;
}

bool WayOfText::Cuts::IsPlaceIn(const TaintNode& aNode) const {
  // A text that was taken without a step is shorter than that of the step. Of a
  // loop that was left out nobody knows which round gave the text.
  return mIsCut && mIsKnown && aNode.operation().length() == mLength &&
         !aNode.repeats() && !aNode.isOfRound();
}

void WayOfText::AddMove(const TaintNode& aNode, uint32_t aIndex, Walk& aWalk) {
  Cuts& cuts = aWalk.mCuts;
  cuts.mIsKnown &= !aWalk.mIsAfterGap;
  const TaintOperation& operation = aNode.operation();
  if (operation.isCut() || operation.isJoin()) {
    if (operation.isCut()) {
      cuts.AddCut(operation.part());
    } else {
      cuts.AddJoin(operation.part());
    }
    cuts.mIsKnown &= !aNode.repeats() && !aNode.isOfRound();
    return;
  }
  const Place place{aIndex, operation.number(), cuts.mBegin, cuts.mEnd};
  AddPlace(cuts.mOf, cuts.IsPlaceIn(aNode) ? Some(place) : Nothing());
  cuts = Cuts{aIndex, operation.lengthBefore()};
  cuts.mIsKnown = !aNode.repeats() && !aNode.isOfRound();
}

void WayOfText::PlaceOfAll::Add(const Maybe<Place>& aPlace) {
  mPlace = mIsNoted && mPlace != aPlace ? Nothing() : aPlace;
  mIsNoted = true;
}

void WayOfText::AddPlace(uint32_t aOf, const Maybe<Place>& aPlace) {
  (aOf == kText ? mFrom : mSteps[aOf].mFrom).Add(aPlace);
}

Maybe<WayOfText::Place> WayOfText::PlaceOf(uint32_t aOf) const {
  const Maybe<Place>& place = (aOf == kText ? mFrom : mSteps[aOf].mFrom).Get();
  // Of several runs the newest one is meant.
  const bool isKnown = mIsWhole && place &&
                       mSteps[place->mStep].LastRun() == place->mRun &&
                       (aOf == kText || !mSteps[aOf].HasSeveralRuns());
  return isKnown ? place : Nothing();
}

void WayOfText::AddTop(uint32_t aStep) {
  if (!mTops.Contains(aStep)) {
    mTops.AppendElement(aStep);
  }
}

uint32_t WayOfText::IndexOfRun(const TaintOperation& aOperation,
                               uint32_t aDepth) {
  // The ranges of a text came through the same last steps and share their
  // operations, so most runs were counted with the flow before.
  if (aDepth < mPassed.Length() && mPassed[aDepth].mRun == &aOperation) {
    return mPassed[aDepth].mIndex;
  }
  const uint32_t index = IndexOf(aOperation);
  if (index == kNone) {
    return kNone;
  }
  Step& step = mSteps[index];
  if (IsOwnOrigin(step.Operation()) || !IsOwnOrigin(aOperation)) {
    step.AddRun(aOperation);
  }
  mPassed.EnsureLengthAtLeast(aDepth + 1);
  mPassed[aDepth] = {&aOperation, index};
  return index;
}

uint32_t WayOfText::IndexOf(const TaintOperation& aOperation) {
  for (uint32_t i = 0; i < mSteps.Length(); i++) {
    const TaintOperation& known = mSteps[i].Operation();
    if (&known == &aOperation) {
      return i;
    }
    if (!known.isAtSameLocationAs(aOperation)) {
      continue;
    }
    if (std::string_view(known.name()) == aOperation.name()) {
      return i;
    }
    // One read of the page's own address, of which the origin says less.
    if (known.isSource() && IsOwnOrigin(aOperation)) {
      return i;
    }
    if (IsOwnOrigin(known) && aOperation.isSource()) {
      mSteps[i] = Step(aOperation);
      return i;
    }
  }
  if (mSteps.Length() == kMostSteps) {
    return kNone;
  }
  mSteps.AppendElement(Step(aOperation));
  return mSteps.Length() - 1;
}

bool WayOfText::AddOrder(uint32_t aLater, uint32_t aBefore) {
  nsTArray<uint32_t>& after = mSteps[aLater].mAfter;
  if (after.Contains(aBefore)) {
    return true;
  }
  if (LeadsTo(aBefore, aLater)) {
    return false;
  }
  after.AppendElement(aBefore);
  return true;
}

bool WayOfText::LeadsTo(uint32_t aLater, uint32_t aBefore) const {
  AutoTArray<uint32_t, 16> ahead{aLater};
  std::bitset<kMostSteps> seen;
  for (size_t i = 0; i < ahead.Length(); i++) {
    if (ahead[i] == aBefore) {
      return true;
    }
    for (const uint32_t index : mSteps[ahead[i]].mAfter) {
      if (!seen[index]) {
        seen[index] = true;
        ahead.AppendElement(index);
      }
    }
  }
  return false;
}

}  // namespace mozilla::dom
