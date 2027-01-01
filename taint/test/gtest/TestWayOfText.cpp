/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include <algorithm>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "Taint.h"
#include "WayOfText.h"
#include "gtest/gtest.h"

using mozilla::dom::WayOfText;

namespace {

// Each expression stands on a line of its own.
TaintOperation At(uint32_t aLine, const char* aName) {
  return TaintOperation(
      aName, TaintLocation(u"a.js", aLine, 1, aLine, 1, 1, 1, TaintMd5(), u""),
      std::initializer_list<std::u16string>());
}

TaintOperation InputAt(uint32_t aLine, uint32_t aLength) {
  TaintOperation operation = At(aLine, "location.search");
  operation.setSource();
  operation.setLength(aLength);
  return operation;
}

// Cuts |aTaint| on line 2 and gives how long the text is then.
uint32_t Cut(SafeStringTaint& aTaint, uint32_t aBegin, uint32_t aEnd,
             uint32_t aWhole, uint32_t aLine = 2) {
  TaintOperation operation = At(aLine, "slice");
  operation.setCut(aBegin, aEnd, aWhole);
  aTaint.subtaint(aBegin, aEnd).extend(std::move(operation));
  return aEnd - aBegin;
}

WayOfText WayOf(const StringTaint& aTaint, uint32_t aLength = 0) {
  return WayOfText(aTaint, aLength, aTaint.numberOfLastStep(),
                   [](size_t) { return true; });
}

// The lines of the steps, the last one first.
std::string Lines(const WayOfText& aWay) {
  std::string lines;
  for (const WayOfText::Step& step : aWay.Steps()) {
    lines += lines.empty() ? "" : " ";
    lines += std::to_string(step.Operation().location().line());
  }
  return lines;
}

// As "2 to 5 on line 1", or "nobody knows".
std::string Told(const WayOfText& aWay,
                 const mozilla::Maybe<WayOfText::Place>& aPlace) {
  if (!aPlace) {
    return "nobody knows";
  }
  const uint32_t line =
      aWay.Steps()[aPlace->mStep].Operation().location().line();
  return std::to_string(aPlace->mBegin) + " to " +
         std::to_string(aPlace->mEnd) + " on line " + std::to_string(line);
}

bool HasCircle(const WayOfText& aWay, uint32_t aStep,
               std::vector<uint32_t>& aAbove) {
  if (std::find(aAbove.begin(), aAbove.end(), aStep) != aAbove.end()) {
    return true;
  }
  aAbove.push_back(aStep);
  for (const uint32_t before : aWay.Steps()[aStep].After()) {
    if (HasCircle(aWay, before, aAbove)) {
      return true;
    }
  }
  aAbove.pop_back();
  return false;
}

}  // namespace

TEST(WayOfTaintedText, CutsAddUpToOnePlace)
{
  SafeStringTaint taint(0, 20, InputAt(1, 20));
  Cut(taint, 3, 20, 20);
  Cut(taint, 1, 12, 17, 4);
  uint32_t length = Cut(taint, 4, 10, 11);
  const WayOfText cut = WayOf(taint, length);
  EXPECT_EQ("2 4 1", Lines(cut));
  EXPECT_EQ("8 to 14 on line 1", Told(cut, cut.From()));
  // A character of it was taken without a step.
  const WayOfText character = WayOf(taint, 1);
  EXPECT_EQ("nobody knows", Told(character, character.From()));

  TaintOperation decoder = At(3, "decodeURIComponent");
  decoder.setLengths(length, 6);
  taint.extend(std::move(decoder));
  length = Cut(taint, 1, 6, 6);
  const WayOfText decoded = WayOf(taint, length);
  EXPECT_EQ("2 3 4 1", Lines(decoded));
  EXPECT_EQ("1 to 6 on line 3", Told(decoded, decoded.From()));
  EXPECT_EQ("8 to 14 on line 1", Told(decoded, decoded.FromOf(1)));
}

TEST(WayOfTaintedText, ACutOfACharacterThatLeftNoStepIsNotTold)
{
  SafeStringTaint taint(0, 20, InputAt(1, 20));
  Cut(taint, 3, 20, 20);
  // The page took text[5], which has the flow of the text.
  taint.subtaint(5, 6);
  const uint32_t length = Cut(taint, 0, 1, 1);
  const WayOfText way = WayOf(taint, length);
  EXPECT_EQ("nobody knows", Told(way, way.From()));
}

TEST(WayOfTaintedText, APlaceIsInThatOfTheJoinedTextsThatHasAllOfIt)
{
  // Five characters of the page, and then the input.
  const auto joined = [] {
    SafeStringTaint taint(0, 10, InputAt(1, 10));
    taint.shift(0, 5);
    TaintOperation join = At(3, "concat");
    join.setJoin(5, 15, 15);
    taint.extend(std::move(join));
    return taint;
  };
  SafeStringTaint input = joined();
  const WayOfText within = WayOf(input, Cut(input, 7, 12, 15));
  EXPECT_EQ("2 3 1", Lines(within));
  EXPECT_EQ("2 to 7 on line 1", Told(within, within.From()));
  SafeStringTaint both = joined();
  const WayOfText across = WayOf(both, Cut(both, 3, 12, 15));
  EXPECT_EQ("nobody knows", Told(across, across.From()));
  const SafeStringTaint whole = joined();
  const WayOfText uncut = WayOf(whole, 15);
  EXPECT_EQ("nobody knows", Told(uncut, uncut.From()));
}

// As by RegExp.$1, which leaves no step.
TEST(WayOfTaintedText, ATextThatWasTakenWithoutAStepHasNoPlace)
{
  SafeStringTaint taint(0, 20, InputAt(1, 20));
  taint.subtaint(8, 12);
  const uint32_t length = Cut(taint, 1, 4, 4);
  const WayOfText way = WayOf(taint, length);
  EXPECT_EQ("nobody knows", Told(way, way.From()));
}

// As |textContent| of several nodes.
TEST(WayOfTaintedText, PartsThatNoStepJoinedStandBesideEachOther)
{
  SafeStringTaint first(0, 4, InputAt(1, 4));
  SafeStringTaint second(0, 4, InputAt(2, 4));
  SafeStringTaint text(first);
  text.concat(second, 4);
  const WayOfText apart = WayOf(text, 8);
  EXPECT_EQ("2 1", Lines(apart));
  EXPECT_EQ((nsTArray<uint32_t>{0, 1}), apart.Tops());
  // Nobody knows how a part was made that came with a message.
  TaintOperation elsewhere = At(3, "slice");
  elsewhere.forgetNumber();
  text.concat(SafeStringTaint(0, 4, elsewhere), 8);
  EXPECT_EQ((nsTArray<uint32_t>{0, 1, WayOfText::kNone}),
            WayOf(text, 12).Tops());
}

// Code that goes from element to element by the names that their attributes
// hold nests as many lookups as it takes steps, and the flow is cut.
TEST(WayOfTaintedText, NothingIsBeforeASourceBehindManyLookups)
{
  TaintFlow name(InputAt(1, 4));
  uint32_t mostBegins = 0;
  for (uint32_t round = 0; round < 300; round++) {
    TaintOperation lookup = At(2, "document.getElementById");
    lookup.setSource();
    TaintFlow found(name);
    found.extend(std::move(lookup));
    SafeStringTaint attribute(0, 4, InputAt(3, 4));
    attribute.overlay(0, 4, found);
    name = attribute.begin()->flow();
    for (const TaintNode& node : name) {
      mostBegins = std::max(mostBegins, node.beginsOthers());
    }
    const WayOfText way = WayOf(attribute, 4);
    for (const WayOfText::Step& step : way.Steps()) {
      const uint32_t line = step.Operation().location().line();
      ASSERT_EQ(line == 1 || line == 3, step.After().IsEmpty())
          << "line " << line << " in round " << round;
    }
  }
  EXPECT_EQ(uint32_t(TaintNode::kMostOthers), mostBegins);
}

TEST(WayOfTaintedText, AWayHasNoMoreThanSoManySteps)
{
  SafeStringTaint taint(0, 4, InputAt(1, 4));
  for (uint32_t line = 2; line < 2000; line++) {
    taint.extend(At(line, "replace"));
  }
  const WayOfText way = WayOf(taint, 4);
  EXPECT_FALSE(way.IsWhole());
  EXPECT_EQ(512u, way.Steps().Length());
  EXPECT_TRUE(way.Steps().LastElement().IsAfterGap());
}

TEST(WayOfTaintedText, PiecesThatAreJoinedAreOneStep)
{
  const SafeStringTaint whole(0, 9, InputAt(1, 9));
  SafeStringTaint joined;
  for (uint32_t i = 0; i < 3; i++) {
    SafeStringTaint piece(whole);
    const uint32_t length = Cut(piece, i * 3, i * 3 + 2, 9);
    const WayOfText way = WayOf(piece, length);
    EXPECT_EQ("2 1", Lines(way));
    EXPECT_EQ(std::to_string(i * 3) + " to " + std::to_string(i * 3 + 2) +
                  " on line 1",
              Told(way, way.From()));
    joined.concat(piece, i * 2);
  }
  joined.extend(At(3, "Array.join"));
  const WayOfText way = WayOf(joined, 6);
  EXPECT_EQ("3 2 1", Lines(way));
  EXPECT_EQ("nobody knows", Told(way, way.From()));
  EXPECT_EQ("nobody knows", Told(way, way.FromOf(0)));
  EXPECT_TRUE(way.Steps()[1].HasSeveralRuns());
  EXPECT_LT(way.Steps()[1].FirstRun(), way.Steps()[1].LastRun());
}

// Random texts of a few expressions, joined, cut and changed, each expression
// in loops and helpers alike.
TEST(WayOfTaintedText, IsNoLongerThanTheCodeAndLeadsToEachSource)
{
  std::mt19937 random(7);
  const auto below = [&](uint32_t aMost) { return random() % aMost; };
  for (int round = 0; round < 2000; round++) {
    std::vector<SafeStringTaint> texts;
    for (uint32_t i = 0; i < 3; i++) {
      texts.emplace_back(0, 8, InputAt(1 + i, 8));
    }
    for (int step = 0; step < 24; step++) {
      SafeStringTaint text(texts[below(texts.size())]);
      const uint32_t kind = below(4);
      if (kind == 0) {
        text.concat(texts[below(texts.size())], 8);
        text.extend(At(10 + below(2), "concat"));
        text.subtaint(4, 12);
      } else {
        text.extend(At(10 + kind * 2 + below(2), "replace"));
      }
      texts.push_back(std::move(text));
    }
    const SafeStringTaint& text = texts.back();
    if (!text.hasTaint()) {
      continue;
    }
    std::set<uint32_t> lines;
    for (const TaintRange& range : text) {
      for (const TaintNode& node : range.flow()) {
        lines.insert(node.operation().location().line());
      }
    }
    const WayOfText way = WayOf(text);
    ASSERT_TRUE(way.IsWhole());
    ASSERT_EQ(lines.size(), way.Steps().Length());
    std::vector<uint32_t> above;
    ASSERT_FALSE(HasCircle(way, 0, above))
    << "in round " << round;
    // Each step comes before the first one, however far.
    std::set<uint32_t> reached{0};
    std::vector<uint32_t> ahead{0};
    while (!ahead.empty()) {
      const uint32_t index = ahead.back();
      ahead.pop_back();
      const bool isSource = way.Steps()[index].Operation().isSource();
      ASSERT_EQ(isSource, way.Steps()[index].After().IsEmpty())
          << "in round " << round;
      for (const uint32_t before : way.Steps()[index].After()) {
        if (reached.insert(before).second) {
          ahead.push_back(before);
        }
      }
    }
    ASSERT_EQ(lines.size(), reached.size()) << "in round " << round;
  }
}
