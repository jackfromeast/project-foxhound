/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "gtest/gtest.h"

#include <memory>

#include "nsCOMPtr.h"
#include "nsITaintawareInputStream.h"
#include "nsStringStream.h"

static const char kText[] = "abcdefghij";
static const uint32_t kLength = sizeof(kText) - 1;

struct Read {
  SafeStringTaint mTaint;
  uint32_t mLength = 0;
};

static nsresult ReadPiece(nsITaintawareInputStream*, void* aClosure,
                          const char*, uint32_t, uint32_t aCount,
                          const StringTaint& aTaint, uint32_t* aWritten) {
  auto* all = static_cast<Read*>(aClosure);
  const bool isOwn = !aTaint.hasTaint() || (aTaint.end() - 1)->end() <= aCount;
  EXPECT_TRUE(isOwn);
  if (isOwn) {
    all->mTaint.concat(aTaint, all->mLength);
  }
  all->mLength += aCount;
  *aWritten = aCount;
  return NS_OK;
}

// Each piece of a text comes with its own taint, and no copy of it stays
// behind.
TEST(TestTaintStream, ReadInPieces)
{
  std::weak_ptr<const TaintOperation> operation;
  {
    SafeStringTaint taint(2, 9, TaintOperation("source"));
    operation = taint.begin()->flow().head()->sharedOperation();
    nsCOMPtr<nsIInputStream> stream;
    ASSERT_EQ(NS_NewByteInputStream(getter_AddRefs(stream),
                                    mozilla::Span(kText, kLength),
                                    NS_ASSIGNMENT_COPY, taint),
              NS_OK);
    nsCOMPtr<nsITaintawareInputStream> tainted = do_QueryInterface(stream);
    ASSERT_TRUE(tainted);

    Read all;
    uint32_t read = 0;
    do {
      ASSERT_EQ(tainted->TaintedReadSegments(ReadPiece, &all, 4, &read), NS_OK);
    } while (read > 0);
    EXPECT_EQ(all.mLength, kLength);
    ASSERT_TRUE(all.mTaint.hasTaint());
    EXPECT_EQ(all.mTaint.begin()->begin(), 2u);
    EXPECT_EQ((all.mTaint.end() - 1)->end(), 9u);
  }
  EXPECT_TRUE(operation.expired());
}
