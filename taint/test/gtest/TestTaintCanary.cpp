/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include <string>
#include <vector>

#include "gtest/gtest.h"

#include "js/friend/TaintCanary.h"

namespace {

const std::string kToken = "fxk2c9q4m7w1z8a3b6d0e5g2h4j7n9p1";  // 32 chars

std::vector<uint32_t> TokensOf(const std::string& aText) {
  uint32_t begins[JS::kMaxCanariesPerSink];
  size_t n = JS::FindTaintCanaries(
      mozilla::Span(reinterpret_cast<const JS::Latin1Char*>(aText.data()),
                    aText.size()),
      begins);
  std::vector<uint32_t> out(begins, begins + n);

  std::u16string wide(aText.begin(), aText.end());
  uint32_t wideBegins[JS::kMaxCanariesPerSink];
  size_t wideN = JS::FindTaintCanaries(
      mozilla::Span(wide.data(), wide.size()), wideBegins);
  EXPECT_EQ(std::vector<uint32_t>(wideBegins, wideBegins + wideN), out)
      << "one-byte and two-byte agree";
  EXPECT_EQ(JS::HasTaintCanary(mozilla::Span(wide.data(), wide.size())),
            n > 0);
  EXPECT_EQ(JS::HasTaintCanary(mozilla::Span(aText.data(), aText.size())),
            n > 0);
  return out;
}

}  // namespace

TEST(TaintCanary, TokenFormat)
{
  ASSERT_EQ(kToken.size(), JS::kTaintCanaryLength);
  EXPECT_EQ(TokensOf(kToken), std::vector<uint32_t>({0}));
  EXPECT_EQ(TokensOf("<b>" + kToken + "'\"<x></b>"),
            std::vector<uint32_t>({3}));
  EXPECT_EQ(TokensOf("a=" + kToken), std::vector<uint32_t>({2}));
  EXPECT_TRUE(TokensOf(kToken.substr(0, 31)).empty());
  std::string upper = kToken;
  upper[10] = 'Q';
  EXPECT_TRUE(TokensOf(upper).empty());
  std::string dash = kToken;
  dash[20] = '-';
  EXPECT_TRUE(TokensOf(dash).empty());
  EXPECT_TRUE(TokensOf("FX" + kToken.substr(2)).empty());
  EXPECT_TRUE(TokensOf("").empty());
  EXPECT_TRUE(TokensOf("fx").empty());
}

TEST(TaintCanary, AdjacentAndLongRuns)
{
  EXPECT_EQ(TokensOf(kToken + kToken), std::vector<uint32_t>({0, 32}));
  EXPECT_EQ(TokensOf(kToken + "0"), std::vector<uint32_t>({0}));
  EXPECT_EQ(TokensOf("a" + kToken + "zz" + kToken),
            std::vector<uint32_t>({1, 35}));
  // A failed run is skipped without hiding a later token.
  EXPECT_EQ(TokensOf("fxabc-" + kToken), std::vector<uint32_t>({6}));
  EXPECT_EQ(TokensOf("fxfx" + kToken.substr(2)),
            std::vector<uint32_t>({0}));
}

// Scripts of advertisers write addresses of random letters and digits, in which
// "fx" stands by chance.
TEST(TaintCanary, ScrambledText)
{
  const std::string other(25, 'q');
  EXPECT_EQ(TokensOf("page" + kToken + "item"), std::vector<uint32_t>({4}));
  EXPECT_EQ(TokensOf(other + kToken), std::vector<uint32_t>({25}));
  EXPECT_EQ(TokensOf(std::string(40, 'a') + kToken), std::vector<uint32_t>({40}));
  EXPECT_TRUE(TokensOf(other + kToken + other).empty());
  EXPECT_TRUE(TokensOf(kToken + other + other).empty());
  EXPECT_EQ(TokensOf(other + kToken + other + "-" + kToken),
            std::vector<uint32_t>({83}));
  EXPECT_EQ(TokensOf(other + "-" + kToken + "-" + other),
            std::vector<uint32_t>({26}));
}

TEST(TaintCanary, PathologicalRunIsLinear)
{
  std::string text;
  for (int i = 0; i < 100000; i++) {
    text += "fxfxfxfxfxfxfx-";
  }
  text += kToken;
  EXPECT_EQ(TokensOf(text), std::vector<uint32_t>({1500000}));
}

TEST(TaintCanary, CapsTheCount)
{
  std::string text;
  for (size_t i = 0; i < JS::kMaxCanariesPerSink + 5; i++) {
    text += kToken + " ";
  }
  EXPECT_EQ(TokensOf(text).size(), JS::kMaxCanariesPerSink);
}
