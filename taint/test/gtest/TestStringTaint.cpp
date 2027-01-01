/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "gtest/gtest.h"

#include "Taint.h"

#include <algorithm>
#include <string>
#include <vector>

namespace {

// Taint.h requires the ranges of a StringTaint to be sorted, non-empty and
// disjoint; DEBUG builds assert it via check_ranges. The in place range
// mutations rely on it, so every test asserts it after mutating.
void ExpectWellFormed(const StringTaint& aTaint) {
  uint32_t lastEnd = 0;
  bool first = true;
  for (const auto& range : aTaint) {
    EXPECT_LT(range.begin(), range.end())
        << "range [" << range.begin() << "," << range.end() << ") is empty";
    if (!first) {
      EXPECT_LE(lastEnd, range.begin())
          << "range [" << range.begin() << "," << range.end()
          << ") overlaps or precedes the previous range ending at " << lastEnd;
    }
    lastEnd = range.end();
    first = false;
  }
}

// [begin, end) pairs of a taint, for concise comparisons.
std::vector<std::pair<uint32_t, uint32_t>> RangesOf(const StringTaint& aTaint) {
  std::vector<std::pair<uint32_t, uint32_t>> ranges;
  for (const auto& range : aTaint) {
    ranges.emplace_back(range.begin(), range.end());
  }
  return ranges;
}

TaintOperation Source(const char* aName) {
  TaintOperation op(aName);
  op.setSource();
  return op;
}

SafeStringTaint Tainted(const char* aSource, uint32_t aBegin, uint32_t aEnd) {
  return SafeStringTaint(aBegin, aEnd, Source(aSource));
}

// n disjoint ranges of width w, spaced 2 * w apart: [0,w) [2w,3w) ...
SafeStringTaint MultiRange(uint32_t aCount, uint32_t aWidth) {
  SafeStringTaint taint;
  for (uint32_t i = 0; i < aCount; i++) {
    taint.append(TaintRange(i * 2 * aWidth, i * 2 * aWidth + aWidth,
                            TaintFlow(Source("source"))));
  }
  return taint;
}

using Ranges = std::vector<std::pair<uint32_t, uint32_t>>;

}  // namespace

TEST(TaintNode, CompareOnlySourceSetsOnlyBit31)
{
  TaintFlow origin(Source("MessageEvent.origin"));
  EXPECT_EQ(kCompareOnlySourceMask, origin.head()->compareOnlySourceMask());
  EXPECT_EQ(0u, origin.head()->attackerSourceMask());

  TaintFlow data(Source("MessageEvent"));
  EXPECT_EQ(0u, data.head()->compareOnlySourceMask());
  EXPECT_EQ(AttackerSourceBit("MessageEvent"), data.head()->attackerSourceMask());

  // A name that only shares a prefix is no compare-only source.
  TaintFlow longer(Source("MessageEvent.origin2"));
  EXPECT_EQ(0u, longer.head()->sourceMask());
}

TEST(TaintNode, CompareOnlyBitSurvivesDerivedNodes)
{
  TaintFlow flow(Source("MessageEvent.origin"));
  flow.extend(TaintOperation("toLowerCase"));
  flow.extend(TaintOperation("slice"));
  EXPECT_EQ(kCompareOnlySourceMask, flow.head()->compareOnlySourceMask());
  EXPECT_EQ(0u, flow.head()->attackerSourceMask());

  // A string forwarded to another frame gets the attacker source on top.
  flow.extend(Source("MessageEvent"));
  EXPECT_EQ(kCompareOnlySourceMask, flow.head()->compareOnlySourceMask());
  EXPECT_EQ(AttackerSourceBit("MessageEvent"), flow.head()->attackerSourceMask());
}

TEST(TaintNode, CollectMasksKeepAttackerAndCompareOnlyApart)
{
  SafeStringTaint taint;
  taint.append(TaintRange(0, 4, TaintFlow(Source("MessageEvent.origin"))));
  taint.append(TaintRange(4, 8, TaintFlow(Source("location.hash"))));
  EXPECT_EQ(kCompareOnlySourceMask, CollectCompareOnlySourceMask(taint));
  EXPECT_EQ(AttackerSourceBit("location.hash"), CollectAttackerSourceMask(taint));

  SafeStringTaint attackerOnly = Tainted("location.hash", 0, 4);
  EXPECT_EQ(0u, CollectCompareOnlySourceMask(attackerOnly));
  EXPECT_EQ(0u, CollectCompareOnlySourceMask(SafeStringTaint()));
}

TEST(TaintNode, SinkTaintLeavesOutOnlyCompareOnlyRanges)
{
  TaintFlow forwarded(Source("MessageEvent.origin"));
  forwarded.extend(Source("MessageEvent"));
  SafeStringTaint taint;
  taint.append(TaintRange(0, 4, TaintFlow(Source("MessageEvent.origin"))));
  taint.append(TaintRange(4, 8, forwarded));
  EXPECT_TRUE(IsHiddenFromSinks(*taint.begin()));
  EXPECT_FALSE(IsHiddenFromSinks(*(taint.begin() + 1)));
  EXPECT_TRUE(HasRangeHiddenFromSinks(taint));
  EXPECT_TRUE(HasSinkTaint(taint));
  EXPECT_EQ(kCompareOnlySourceMask | AttackerSourceBit("MessageEvent"),
            CollectSourceMask(taint));

  SafeStringTaint originOnly = Tainted("MessageEvent.origin", 0, 4);
  EXPECT_TRUE(HasRangeHiddenFromSinks(originOnly));
  EXPECT_FALSE(HasSinkTaint(originOnly));

  SafeStringTaint attacker = Tainted("location.hash", 0, 4);
  EXPECT_FALSE(HasRangeHiddenFromSinks(attacker));
  EXPECT_TRUE(HasSinkTaint(attacker));
  EXPECT_FALSE(HasSinkTaint(SafeStringTaint()));
}

// JSON.stringify leaves the flow of the names of an object on its brace.
TEST(TaintNode, AStepOfNamesHidesTheFlowBeforeIt)
{
  TaintFlow names(Source("location.hash"));
  names.extend(TaintOperation("split"));
  TaintFlow brace =
      TaintFlow::extend(names, TaintOperation(kNamesOperation.data()));
  brace.extend(TaintOperation("JSON.stringify"));

  SafeStringTaint text;
  text.append(TaintRange(0, 1, brace));
  EXPECT_EQ(0u, CollectSourceMask(text));
  EXPECT_EQ(0u, CollectAttackerSourceMask(text));
  EXPECT_TRUE(IsRangeOfNames(*text.begin()));
  EXPECT_FALSE(HasSinkTaint(text));
  std::string steps;
  for (const TaintNode& node : brace) {
    steps += node.operation().name();
  }
  EXPECT_EQ("JSON.stringify", steps);

  // The flow of the names is still there, with the steps since then.
  EXPECT_EQ(AttackerSourceBit("location.hash"), brace.sourcesOfNames());
  steps.clear();
  for (const TaintNode& node : brace.flowOfNames()) {
    steps += std::string(node.operation().name()) + " ";
  }
  EXPECT_EQ("JSON.stringify split location.hash ", steps);
  EXPECT_FALSE(names.flowOfNames());

  // A flow that is copied node by node keeps the step.
  EXPECT_EQ(brace.sourcesOfNames(),
            TaintFlow::append(TaintFlow(), brace).sourcesOfNames());

  // The storage marks the whole text, and the brace with it.
  brace.extend(Source("localStorage.getItem"));
  EXPECT_EQ(AttackerSourceBit("localStorage.getItem"),
            brace.head()->attackerSourceMask());
  EXPECT_FALSE(IsRangeOfNames(TaintRange(0, 1, brace)));
  EXPECT_EQ(AttackerSourceBit("localStorage.getItem") |
                AttackerSourceBit("location.hash"),
            brace.sourcesOfNames());
}

// So that no record shows a text with the names of a cookie.
TEST(TaintNode, AStepOfNamesKeepsTheMaskOfACookie)
{
  TaintFlow brace(Source("document.cookie"));
  brace.extend(Source("location.hash"));
  brace.extend(TaintOperation(kNamesOperation.data()));
  EXPECT_EQ(AttackerSourceBit("document.cookie"),
            brace.head()->attackerSourceMask());
  EXPECT_TRUE(IsRangeOfNames(TaintRange(0, 1, brace)));
}

// The keys of a cache can be texts of JSON, so that a flow has such a step for
// each round of a loop.
TEST(TaintFlow, ACutKeepsTheStepsOfNamesAndTellsOfTheGap)
{
  const auto step = [](const char* name, uint32_t line, uint32_t round) {
    return TaintOperation(
        name, TaintLocation(u"a.js", line, 1, line, 2, 1, 1, TaintMd5(), u""),
        {std::u16string(1, char16_t(u'a' + round))});
  };
  // More than the newest steps, which stay anyway. The first cut comes at another
  // step of the round each time.
  constexpr uint32_t kRound = 20;
  for (uint32_t before = 0; before < kRound; before++) {
    for (const bool isSameRound : {true, false}) {
      TaintFlow flow(Source("document.cookie"));
      size_t taken = 1;
      for (; taken <= before; taken++) {
        flow.extend(step("trim", 100 + taken, 0));
      }
      for (uint32_t i = 0; i < 25; i++) {
        for (uint32_t line = 0; line < kRound; line++) {
          const char* name =
              line == 2 ? kNamesOperation.data() : "normalize";
          flow.extend(line == 2 ? TaintOperation(name)
                                : step(name, line, isSameRound ? 0 : i));
          taken++;
          size_t left = 0;
          bool tells = false;
          for (TaintNode* node = flow.head(); node; node = node->parent()) {
            left++;
            tells |= node->isAfterGap() && !node->operation().isOfNames();
          }
          EXPECT_EQ(left < taken, tells);
        }
        // The names of the cache are texts with names, and still hide them.
        if (i > 0) {
          EXPECT_TRUE(IsRangeOfNames(TaintRange(0, 1, flow.flowOfNames())));
        }
      }
      EXPECT_LT(flow.steps(), isSameRound ? 110u : 135u);
    }
  }
}

// For a text that there is no room for otherwise.
TEST(TaintFlow, OnlyTheSourcesAndTheNewestStepStay)
{
  const auto told = [](TaintFlow flow) {
    flow.keepOnlySources();
    std::string steps;
    for (TaintNode* node = flow.head(); node; node = node->parent()) {
      steps += node->operation().name();
      steps += node->isAfterGap() ? "! " : " ";
    }
    return steps;
  };
  TaintFlow flow(Source("window.name"));
  EXPECT_EQ("window.name ", told(flow));
  flow.extend(TaintOperation("trim"));
  EXPECT_EQ("trim window.name ", told(flow));
  flow.extend(Source("localStorage.getItem"));
  EXPECT_EQ("localStorage.getItem! window.name ", told(flow));
  flow.extend(TaintOperation("trim"));
  flow.extend(Source("localStorage.getItem"));
  flow.extend(Source("location.hash"));
  EXPECT_EQ("location.hash! localStorage.getItem! window.name ", told(flow));
  flow.extend(TaintOperation("trim"));
  flow.extend(TaintOperation("normalize"));
  EXPECT_EQ(
      "normalize! location.hash! localStorage.getItem! window.name ",
      told(flow));

  // The names of an object tell of the gap in their own flow too.
  flow.extend(TaintOperation(kNamesOperation.data()));
  TaintFlow brace = flow;
  brace.keepOnlySources();
  EXPECT_EQ(told(flow.flowOfNames()), told(brace.flowOfNames()));
  EXPECT_TRUE(IsRangeOfNames(TaintRange(0, 1, brace)));
  EXPECT_EQ(flow.sourcesOfNames(), brace.sourcesOfNames());

  // An answer of a server is an origin as well, and the steps behind the names
  // are a flow of their own.
  TaintFlow answer(Source("location.hash"));
  answer.extend(Source("fetch.text()"));
  answer.extend(TaintOperation(kNamesOperation.data()));
  answer.extend(Source("fetch.text()"));
  answer.extend(TaintOperation("trim"));
  answer.extend(Source("fetch.text()"));
  answer.extend(TaintOperation("trim"));
  EXPECT_EQ("trim! fetch.text() JSON.stringify.names fetch.text() location.hash ",
            told(answer));

  // A text that a page only compares stays hidden from sinks.
  TaintFlow origin(Source("element.attribute"));
  origin.extend(TaintOperation("trim"));
  origin.extend(Source("MessageEvent.origin"));
  origin.extend(TaintOperation("trim"));
  origin.extend(TaintOperation("trim"));
  EXPECT_TRUE(IsHiddenFromSinks(TaintRange(0, 1, origin)));
  origin.keepOnlySources();
  EXPECT_EQ(3u, origin.steps());
  EXPECT_TRUE(IsHiddenFromSinks(TaintRange(0, 1, origin)));
}

TEST(StringTaint, EmptyByDefault)
{
  SafeStringTaint taint;
  EXPECT_FALSE(taint.hasTaint());
  EXPECT_EQ(taint.begin(), taint.end());
  EXPECT_EQ(nullptr, taint.at(0));
  EXPECT_FALSE(taint.atRef(0).isNotEmpty());
}

TEST(StringTaint, AppendMergesAdjacentRangesSharingAFlow)
{
  TaintFlow flow(Source("location.hash"));
  SafeStringTaint taint;
  taint.append(TaintRange(0, 4, flow));
  taint.append(TaintRange(4, 8, flow));
  EXPECT_EQ(Ranges({{0, 8}}), RangesOf(taint));

  // A different flow must not be merged into the previous range.
  taint.append(TaintRange(8, 12, TaintFlow(Source("document.cookie"))));
  EXPECT_EQ(Ranges({{0, 8}, {8, 12}}), RangesOf(taint));
  ExpectWellFormed(taint);
}

TEST(StringTaint, AppendIgnoresEmptyFlows)
{
  SafeStringTaint taint;
  taint.append(TaintRange(0, 4, TaintFlow()));
  EXPECT_FALSE(taint.hasTaint());
}

TEST(StringTaint, SubTaintSelectsAndRebasesRanges)
{
  SafeStringTaint taint = MultiRange(3, 4);  // [0,4) [8,12) [16,20)

  // Fully inside one range.
  EXPECT_EQ(Ranges({{0, 2}}), RangesOf(taint.safeSubTaint(1, 3)));
  // Spanning a gap picks up both sides, clipped and rebased to zero.
  EXPECT_EQ(Ranges({{0, 2}, {6, 10}}), RangesOf(taint.safeSubTaint(2, 12)));
  // A window that lands entirely in a gap selects nothing.
  EXPECT_FALSE(taint.safeSubTaint(4, 8).hasTaint());
  // Past the end selects nothing.
  EXPECT_FALSE(taint.safeSubTaint(100, 200).hasTaint());
  // An inverted or empty window selects nothing.
  EXPECT_FALSE(taint.safeSubTaint(5, 5).hasTaint());
}

TEST(StringTaint, ClearBetweenHandlesEveryOverlapShape)
{
  // No intersection leaves the taint untouched.
  {
    SafeStringTaint taint = MultiRange(2, 4);  // [0,4) [8,12)
    taint.clearBetween(4, 8);
    EXPECT_EQ(Ranges({{0, 4}, {8, 12}}), RangesOf(taint));
    ExpectWellFormed(taint);
  }
  // Trimming the tail of a range.
  {
    SafeStringTaint taint = MultiRange(2, 4);
    taint.clearBetween(2, 6);
    EXPECT_EQ(Ranges({{0, 2}, {8, 12}}), RangesOf(taint));
    ExpectWellFormed(taint);
  }
  // Trimming the head of a range.
  {
    SafeStringTaint taint = MultiRange(2, 4);
    taint.clearBetween(6, 10);
    EXPECT_EQ(Ranges({{0, 4}, {10, 12}}), RangesOf(taint));
    ExpectWellFormed(taint);
  }
  // A span strictly inside a range splits it in two.
  {
    SafeStringTaint taint = Tainted("src", 0, 10);
    taint.clearBetween(4, 6);
    EXPECT_EQ(Ranges({{0, 4}, {6, 10}}), RangesOf(taint));
    ExpectWellFormed(taint);
  }
  // Covering everything clears the taint entirely.
  {
    SafeStringTaint taint = MultiRange(2, 4);
    taint.clearBetween(0, 100);
    EXPECT_FALSE(taint.hasTaint());
  }
  // An empty span is a no-op.
  {
    SafeStringTaint taint = MultiRange(2, 4);
    taint.clearBetween(5, 5);
    EXPECT_EQ(Ranges({{0, 4}, {8, 12}}), RangesOf(taint));
  }
  // Mutating an untainted instance stays untainted.
  {
    SafeStringTaint taint;
    taint.clearBetween(0, 10);
    taint.clearAt(3);
    taint.clearAfter(2);
    EXPECT_FALSE(taint.hasTaint());
  }
}

TEST(StringTaint, ShiftMovesAndSplitsRanges)
{
  // Everything at or after the index moves.
  {
    SafeStringTaint taint = MultiRange(2, 4);  // [0,4) [8,12)
    taint.shift(8, 3);
    EXPECT_EQ(Ranges({{0, 4}, {11, 15}}), RangesOf(taint));
    ExpectWellFormed(taint);
  }
  // A range straddling the index is split around the insertion point.
  {
    SafeStringTaint taint = Tainted("src", 0, 10);
    taint.shift(4, 3);
    EXPECT_EQ(Ranges({{0, 4}, {7, 13}}), RangesOf(taint));
    ExpectWellFormed(taint);
  }
  // Negative shifts move ranges back.
  {
    SafeStringTaint taint = MultiRange(2, 4);
    taint.shift(8, -2);
    EXPECT_EQ(Ranges({{0, 4}, {6, 10}}), RangesOf(taint));
    ExpectWellFormed(taint);
  }
  // A zero shift and a shift past the end are no-ops.
  {
    SafeStringTaint taint = MultiRange(2, 4);
    taint.shift(2, 0);
    taint.shift(100, 5);
    EXPECT_EQ(Ranges({{0, 4}, {8, 12}}), RangesOf(taint));
  }
  // Shifting an untainted instance stays untainted.
  {
    SafeStringTaint taint;
    taint.shift(2, 4);
    EXPECT_FALSE(taint.hasTaint());
  }
}

TEST(StringTaint, InsertPlacesRangesAtTheOffset)
{
  SafeStringTaint inserted = Tainted("window.name", 0, 3);

  // Into an empty instance.
  {
    SafeStringTaint taint;
    taint.insert(5, inserted);
    EXPECT_EQ(Ranges({{5, 8}}), RangesOf(taint));
    ExpectWellFormed(taint);
  }
  // Before, between and after existing ranges. insert() requires the target
  // span to be free of taint, so make room with shift() first as documented.
  {
    SafeStringTaint taint = MultiRange(2, 4);  // [0,4) [8,12)
    taint.shift(4, 3);                         // [0,4) [11,15)
    taint.insert(4, inserted);
    EXPECT_EQ(Ranges({{0, 4}, {4, 7}, {11, 15}}), RangesOf(taint));
    ExpectWellFormed(taint);
  }
  // Inserting an empty taint is a no-op.
  {
    SafeStringTaint taint = MultiRange(2, 4);
    taint.insert(4, SafeStringTaint());
    EXPECT_EQ(Ranges({{0, 4}, {8, 12}}), RangesOf(taint));
  }
}

TEST(StringTaint, ReplaceClearsShiftsAndInserts)
{
  SafeStringTaint replacement = Tainted("replacement", 0, 5);
  SafeStringTaint taint = Tainted("src", 0, 20);

  // Replace [4,8) with something 5 characters long.
  taint.replace(4, 8, 5, replacement);
  ExpectWellFormed(taint);
  EXPECT_EQ(Ranges({{0, 4}, {4, 9}, {9, 21}}), RangesOf(taint));
}

TEST(StringTaint, AtFindsTheFlowCoveringAnIndex)
{
  SafeStringTaint taint = MultiRange(2, 4);  // [0,4) [8,12)
  EXPECT_NE(nullptr, taint.at(0));
  EXPECT_NE(nullptr, taint.at(3));
  EXPECT_EQ(nullptr, taint.at(4));  // first index of the gap
  EXPECT_EQ(nullptr, taint.at(7));
  EXPECT_NE(nullptr, taint.at(8));
  EXPECT_NE(nullptr, taint.at(11));
  EXPECT_EQ(nullptr, taint.at(12));  // one past the last range
  EXPECT_EQ(nullptr, taint.at(1000));

  // atRef mirrors at, returning the empty flow where at returns null.
  EXPECT_TRUE(taint.atRef(0).isNotEmpty());
  EXPECT_FALSE(taint.atRef(5).isNotEmpty());
}

// Regression test: TaintRange::operator<(uint32_t) used a strict comparison,
// so lower_bound stopped on the range ending exactly at the index and at()
// reported no taint on every boundary between two adjacent ranges. Adjacent
// ranges occur whenever neighbouring characters carry different flows, which
// append() cannot merge.
TEST(StringTaint, AtFindsTaintOnAdjacentRangeBoundaries)
{
  SafeStringTaint taint;
  taint.append(TaintRange(0, 3, TaintFlow(Source("A"))));
  taint.append(TaintRange(3, 4, TaintFlow(Source("B"))));
  taint.append(TaintRange(4, 8, TaintFlow(Source("A"))));
  ASSERT_EQ(Ranges({{0, 3}, {3, 4}, {4, 8}}), RangesOf(taint));

  const char* expected[] = {"A", "A", "A", "B", "A", "A", "A", "A"};
  for (uint32_t i = 0; i < 8; i++) {
    const TaintFlow* flow = taint.at(i);
    ASSERT_NE(nullptr, flow) << "no taint reported at index " << i;
    EXPECT_STREQ(expected[i], flow->source().name()) << "at index " << i;
    EXPECT_STREQ(expected[i], taint.atRef(i).source().name())
        << "atRef disagrees with at at index " << i;
  }
  // One past the last range is genuinely untainted.
  EXPECT_EQ(nullptr, taint.at(8));
}

TEST(StringTaint, CopyAndMovePreserveRanges)
{
  SafeStringTaint taint = MultiRange(3, 4);
  const Ranges expected = RangesOf(taint);

  SafeStringTaint copied(taint);
  EXPECT_EQ(expected, RangesOf(copied));
  // The copy is independent of the original.
  copied.clearBetween(0, 100);
  EXPECT_FALSE(copied.hasTaint());
  EXPECT_EQ(expected, RangesOf(taint));

  SafeStringTaint assigned;
  assigned = taint;
  EXPECT_EQ(expected, RangesOf(assigned));

  SafeStringTaint moved(std::move(assigned));
  EXPECT_EQ(expected, RangesOf(moved));
}

TEST(StringTaint, SafeStringTaintMovesTakeTheRanges)
{
  SafeStringTaint source = MultiRange(3, 4);
  const Ranges expected = RangesOf(source);

  SafeStringTaint assigned;
  assigned = std::move(source);
  EXPECT_EQ(expected, RangesOf(assigned));
  EXPECT_FALSE(source.hasTaint());

  // A plain StringTaint has a trivial destructor, so a SafeStringTaint made
  // from it must take its ranges rather than copy them.
  StringTaint plain(assigned);
  SafeStringTaint adopted(std::move(plain));
  EXPECT_FALSE(plain.hasTaint());
  EXPECT_EQ(expected, RangesOf(adopted));

  StringTaint other(adopted);
  SafeStringTaint reassigned;
  reassigned = std::move(other);
  EXPECT_FALSE(other.hasTaint());
  EXPECT_EQ(expected, RangesOf(reassigned));
}

TEST(StringTaint, ConcatOffsetsTheAppendedRanges)
{
  SafeStringTaint piece = Tainted("document.cookie", 0, 4);
  SafeStringTaint out;
  out.concat(piece, 0);
  out.concat(piece, 10);
  EXPECT_EQ(Ranges({{0, 4}, {10, 14}}), RangesOf(out));
  ExpectWellFormed(out);
}

TEST(StringTaint, Base64ResizesRangesBothWays)
{
  SafeStringTaint taint = Tainted("src", 0, 9);
  taint.toBase64();
  ExpectWellFormed(taint);
  taint.fromBase64();
  ExpectWellFormed(taint);
  // Conversion over-approximates, so the range may only grow.
  EXPECT_LE(taint.begin()->begin(), 0u);
  EXPECT_GE(taint.begin()->end(), 9u);
}

TEST(StringTaint, Base64MarksTheCharactersThatHoldABitOfTheRange)
{
  for (uint32_t begin = 0; begin < 12; begin++) {
    for (uint32_t end = begin + 1; end < 16; end++) {
      // A character has 6 bits of the text and a byte 8.
      uint32_t first = UINT32_MAX;
      uint32_t last = 0;
      for (uint32_t i = 0; i < 32; i++) {
        if (i * 6 < end * 8 && begin * 8 < (i + 1) * 6) {
          first = std::min(first, i);
          last = i;
        }
      }
      SafeStringTaint taint = Tainted("src", begin, end);
      taint.toBase64();
      EXPECT_EQ(Ranges({{first, last + 1}}), RangesOf(taint))
          << begin << " to " << end;

      // Whole groups of three come back as they were.
      taint.fromBase64();
      if (begin % 3 == 0 && end % 3 == 0) {
        EXPECT_EQ(Ranges({{begin, end}}), RangesOf(taint));
      }
      EXPECT_LE(taint.begin()->begin(), begin);
      EXPECT_GE(taint.begin()->end(), end);
    }
  }
}

TEST(StringTaint, Base64OfALongText)
{
  // The bits of these do not fit in 32 bits, in either direction.
  SafeStringTaint taint = Tainted("src", 600'000'000, 600'000'003);
  taint.toBase64();
  EXPECT_EQ(Ranges({{800'000'000, 800'000'004}}), RangesOf(taint));
  taint.fromBase64();
  EXPECT_EQ(Ranges({{600'000'000, 600'000'003}}), RangesOf(taint));
}

TEST(StringTaint, Base64OfNeighborsWithAFlowEach)
{
  SafeStringTaint taint;
  for (uint32_t i = 0; i < 3; i++) {
    taint.append(TaintRange(i, i + 1, TaintFlow(Source("source"))));
  }
  taint.toBase64();
  ExpectWellFormed(taint);
  // The first of two bytes keeps the character that both have a part of.
  Ranges ranges = RangesOf(taint);
  ASSERT_EQ(3u, ranges.size());
  EXPECT_EQ(Ranges({{0, 2}, {2, 3}}), Ranges(ranges.begin(), ranges.end() - 1));
  EXPECT_EQ(3u, ranges.back().first);
}

TEST(StringTaint, ExtendAddsAnOperationToEveryRange)
{
  SafeStringTaint taint = MultiRange(2, 4);
  taint.extend(TaintOperation("String.prototype.toLowerCase"));
  for (const auto& range : taint) {
    EXPECT_STREQ("String.prototype.toLowerCase",
                 range.flow().head()->operation().name());
    // The source is still reachable underneath the new operation.
    EXPECT_STREQ("source", range.flow().source().name());
  }

  // Extending an untainted instance stays untainted.
  SafeStringTaint empty;
  empty.extend(TaintOperation("String.prototype.trim"));
  EXPECT_FALSE(empty.hasTaint());
}

// Regression test: overlay() used to build the trailing non-overlapping part
// of a range as [current->end(), end) instead of [end, current->end()), which
// produced a range whose begin was greater than its end.
TEST(StringTaint, OverlayEndingInsideARangeKeepsRangesWellFormed)
{
  for (uint32_t begin = 0; begin < 24; begin += 3) {
    for (uint32_t end = begin + 1; end < begin + 20; end += 3) {
      SafeStringTaint taint = MultiRange(3, 5);
      taint.overlay(begin, end, TaintOperation("String.prototype.replace"));
      ExpectWellFormed(taint);
    }
  }

  // The specific shape that used to invert: overlay ending inside a range.
  SafeStringTaint taint = Tainted("src", 0, 20);
  taint.overlay(4, 10, TaintOperation("String.prototype.replace"));
  ExpectWellFormed(taint);
  EXPECT_EQ(Ranges({{0, 4}, {4, 10}, {10, 20}}), RangesOf(taint));
}

// Regression test: set() used to hand insert() a range already positioned at
// [index, index + 1). insert() offsets the ranges it is given by index, so the
// taint landed at [2 * index, 2 * index + 1) and left the ranges unsorted.
TEST(StringTaint, SetPlacesTaintAtTheGivenIndex)
{
  // Appending past the end of the last range.
  {
    SafeStringTaint taint = MultiRange(1, 4);  // [0,4)
    taint.set(9, TaintFlow(Source("set")));
    EXPECT_EQ(Ranges({{0, 4}, {9, 10}}), RangesOf(taint));
    ExpectWellFormed(taint);
  }
  // Overwriting a character inside an existing range.
  {
    SafeStringTaint taint = Tainted("src", 0, 8);
    taint.set(3, TaintFlow(Source("set")));
    ExpectWellFormed(taint);
    // The character really carries the new flow.
    const TaintFlow* flow = taint.at(3);
    ASSERT_NE(nullptr, flow);
    EXPECT_STREQ("set", flow->source().name());
    // Its neighbours still carry the original one.
    ASSERT_NE(nullptr, taint.at(2));
    EXPECT_STREQ("src", taint.at(2)->source().name());
    ASSERT_NE(nullptr, taint.at(4));
    EXPECT_STREQ("src", taint.at(4)->source().name());
  }
}

TEST(TaintFlow, ExtendAndAppendBuildTheExpectedChain)
{
  TaintFlow flow(Source("location.hash"));
  flow.extend(TaintOperation("first"));
  flow.extend(TaintOperation("second"));

  EXPECT_STREQ("second", flow.head()->operation().name());
  EXPECT_STREQ("location.hash", flow.source().name());
  EXPECT_TRUE(flow.source().isSource());

  size_t depth = 0;
  for (const TaintNode& node : flow) {
    (void)node;
    depth++;
  }
  EXPECT_EQ(3u, depth);

  // append() replays the second flow onto the first, oldest operation first.
  TaintFlow other(Source("document.cookie"));
  other.extend(TaintOperation("third"));
  TaintFlow joined = TaintFlow::append(flow, other);
  EXPECT_STREQ("third", joined.head()->operation().name());
  EXPECT_STREQ("location.hash", joined.source().name());
}

// The flow of another text on top of one is marked at both ends, also when it has
// a single step.
TEST(StringTaint, OverlayMarksTheFlowOfAnotherText)
{
  const auto marksOf = [](const TaintFlow& other) {
    SafeStringTaint taint(0, 4, Source("location.hash"));
    taint.overlay(0, 4, other);
    taint.extend(Source("element.attribute"));
    std::string marks;
    for (const TaintNode& node : taint.begin()->flow()) {
      marks += std::string(node.endsOthers(), '(');
      marks += node.operation().name();
      marks += std::string(node.beginsOthers(), ')');
      marks += " ";
    }
    return marks;
  };
  TaintFlow lookup(Source("window.name"));
  EXPECT_EQ("element.attribute (window.name) location.hash ", marksOf(lookup));
  lookup.extend(TaintOperation("slice"));
  lookup.extend(Source("document.getElementById"));
  EXPECT_EQ(
      "element.attribute (document.getElementById slice window.name) "
      "location.hash ",
      marksOf(lookup));

  // A step on the text itself is none.
  SafeStringTaint sent(0, 4, Source("location.hash"));
  sent.overlay(0, 4, Source("MessageEvent"));
  EXPECT_EQ(0u, sent.begin()->flow().head()->endsOthers());
}

// Code that reads an attribute, changes it and writes it again makes a flow that is
// cut, and any step of the lookup of the element can go then. What stays has both
// marks or none.
TEST(StringTaint, ACutLeavesTheFlowOfAnotherTextWhole)
{
  // The lookup of an element whose name came out of an element itself.
  TaintFlow inner(Source("window.name"));
  inner.extend(TaintOperation("toLowerCase"));
  inner.extend(Source("document.getElementById"));
  SafeStringTaint name(0, 4, Source("location.search"));
  name.overlay(0, 4, inner);
  name.extend(Source("element.attribute"));
  TaintFlow lookup(name.begin()->flow());
  lookup.extend(Source("document.querySelector"));
  const char* const changes[] = {"escape", "toUpperCase", "unescape",
                                 "toLowerCase", "normalize"};
  for (size_t kinds = 1; kinds <= std::size(changes); kinds++) {
    SafeStringTaint taint(0, 4, Source("location.hash"));
    size_t cuts = 0;
    size_t steps = 0;
    for (size_t round = 0; round < 120; round++) {
      taint.overlay(0, 4, lookup);
      taint.extend(Source("element.attribute"));
      taint.extend(TaintOperation(changes[round * 7 % kinds]));
      const TaintFlow& flow = taint.begin()->flow();
      size_t open = 0;
      size_t now = 0;
      for (const TaintNode& node : flow) {
        now++;
        open += node.endsOthers();
        ASSERT_GE(open, node.beginsOthers())
            << "a begin without an end in round " << round;
        open -= node.beginsOthers();
      }
      ASSERT_EQ(0u, open) << "an end without a begin in round " << round;
      EXPECT_STREQ("location.hash", flow.source().name());
      cuts += now <= steps;
      steps = now;
    }
    EXPECT_GT(cuts, 0u) << "nothing was cut";
  }
}

TEST(TaintFlow, FreeingALongFlowDoesNotOverflowTheStack)
{
  TaintFlow flow(Source("location.hash"));
  for (int i = 0; i < 1000000; i++) {
    flow.extend(TaintOperation("step"));
  }
  EXPECT_STREQ("location.hash", flow.source().name());
}

TEST(TaintFlow, FreeingABranchKeepsTheSharedNodes)
{
  TaintFlow trunk(Source("location.hash"));
  trunk.extend(TaintOperation("shared"));
  {
    TaintFlow branch = TaintFlow::extend(trunk, TaintOperation("branch"));
    EXPECT_STREQ("branch", branch.head()->operation().name());
  }
  EXPECT_STREQ("shared", trunk.head()->operation().name());
  EXPECT_STREQ("location.hash", trunk.source().name());
}

TEST(TaintFlow, EmptyFlowIsFalsy)
{
  TaintFlow flow;
  EXPECT_FALSE(flow.isNotEmpty());
  EXPECT_FALSE(TaintFlow::getEmptyTaintFlow().isNotEmpty());
}

// The end to end tests feed taint in through an X-Taint header. The payload
// has to be strict JSON; unquoted keys are silently discarded, which once left
// the header to DOM path with no working coverage at all.
TEST(TaintSerialization, ParsesStrictJsonAndRejectsMalformedPayloads)
{
  SafeStringTaint parsed(
      ParseStringTaintForE2E("[{\"begin\": 1, \"end\": 5, \"source\": \"e2e\"}]"));
  ASSERT_TRUE(parsed.hasTaint());
  EXPECT_EQ(Ranges({{1, 5}}), RangesOf(parsed));
  EXPECT_STREQ("e2e", parsed.begin()->flow().source().name());

  // Unquoted keys are not JSON.
  EXPECT_FALSE(
      SafeStringTaint(ParseStringTaintForE2E("[{begin: 1, end: 5, source: \"e2e\"}]"))
          .hasTaint());
  // Neither is garbage, a non-array, or a range missing a field.
  EXPECT_FALSE(SafeStringTaint(ParseStringTaintForE2E("not json")).hasTaint());
  EXPECT_FALSE(SafeStringTaint(ParseStringTaintForE2E("{}")).hasTaint());
  EXPECT_FALSE(
      SafeStringTaint(ParseStringTaintForE2E("[{\"begin\": 1, \"end\": 5}]"))
          .hasTaint());
}

// Ranges come from a server, so they can be anything.
TEST(TaintSerialization, RejectsRangesThatAreNone)
{
  const auto parse = [](const char* aRanges) {
    return RangesOf(SafeStringTaint(ParseStringTaintForE2E(aRanges)));
  };
  EXPECT_EQ(Ranges({}), parse("[{\"begin\": 2, \"end\": 2, \"source\": \"e2e\"}]"));
  EXPECT_EQ(Ranges({}), parse("[{\"begin\": 5, \"end\": 2, \"source\": \"e2e\"}]"));
  EXPECT_EQ(Ranges({}), parse("[{\"begin\": 1, \"end\": 3, \"source\": \"e2e\"}, "
                              "{\"begin\": 2, \"end\": 4, \"source\": \"e2e\"}]"));
  // 2^32 + 1 is not 1.
  EXPECT_EQ(Ranges({}), parse("[{\"begin\": 4294967297, \"end\": 4294967299, "
                              "\"source\": \"e2e\"}]"));
  EXPECT_EQ(Ranges({}), parse("[{\"begin\": 1, \"end\": 4294967299, "
                              "\"source\": \"e2e\"}]"));
}

// The one who asks for the taint of a header only copies it, so the taint that it
// gets has to free itself.
static_assert(std::is_same_v<decltype(ParseStringTaintForE2E(std::string())),
                             SafeStringTaint>);

TEST(TaintSerialization, E2ERoundTrip)
{
  SafeStringTaint taint = MultiRange(2, 4);
  SafeStringTaint parsed(
      ParseStringTaintForE2E(SerializeStringTaintForE2E(taint)));
  EXPECT_EQ(RangesOf(taint), RangesOf(parsed));
}

TEST(StringTaint, FitsItsText)
{
  SafeStringTaint taint = MultiRange(3, 4);
  const uint32_t end = std::prev(taint.end())->end();
  EXPECT_TRUE(taint.fits(end));
  EXPECT_TRUE(taint.fits(end + 1));
  EXPECT_FALSE(taint.fits(end - 1));
  EXPECT_TRUE(SafeStringTaint().fits(0));

  SafeStringTaint same(taint);
  same.fitTo(end);
  EXPECT_EQ(RangesOf(taint), RangesOf(same));

  const auto [begin, secondEnd] = RangesOf(taint)[1];
  taint.fitTo(begin + 1);
  ExpectWellFormed(taint);
  EXPECT_EQ(Ranges({RangesOf(same)[0], {begin, begin + 1}}), RangesOf(taint));
  taint.fitTo(0);
  EXPECT_FALSE(taint.hasTaint());
}
