/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "gtest/gtest.h"

#include <memory>

#include "mozilla/Encoding.h"
#include "nsCOMPtr.h"
#include "nsIOutputStream.h"
#include "nsIPipe.h"
#include "nsITaintableInputStream.h"
#include "nsITaintawareInputStream.h"
#include "nsNetUtil.h"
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

// The taint of an answer comes from a header, which can name bytes that the body
// does not have. A reader gets only the taint of the bytes that he reads.
TEST(TestTaintStream, TaintBehindTheEnd)
{
  const SafeStringTaint taint(2, 40, TaintOperation("source"));
  nsCOMPtr<nsIInputStream> bytes;
  ASSERT_EQ(
      NS_NewByteInputStream(getter_AddRefs(bytes),
                            mozilla::Span(kText, kLength),
                            NS_ASSIGNMENT_COPY, taint),
      NS_OK);
  nsCOMPtr<nsIInputStream> pipe;
  nsCOMPtr<nsIOutputStream> writer;
  NS_NewPipe(getter_AddRefs(pipe), getter_AddRefs(writer));
  nsCOMPtr<nsITaintableInputStream> taintable = do_QueryInterface(pipe);
  ASSERT_TRUE(taintable);
  ASSERT_EQ(taintable->SetTaint(taint), NS_OK);
  uint32_t written = 0;
  ASSERT_EQ(writer->Write(kText, kLength, &written), NS_OK);
  ASSERT_EQ(writer->Close(), NS_OK);

  for (const auto& stream : {bytes, pipe}) {
    nsCOMPtr<nsITaintawareInputStream> tainted = do_QueryInterface(stream);
    ASSERT_TRUE(tainted);
    uint32_t length = 0;
    uint32_t read = 0;
    do {
      char piece[4];
      SafeStringTaint taintOfPiece;
      ASSERT_EQ(
          tainted->TaintedRead(piece, sizeof(piece), &taintOfPiece, &read),
          NS_OK);
      EXPECT_TRUE(taintOfPiece.fits(read));
      EXPECT_EQ(taintOfPiece.hasTaint(), read > 0);
      length += read;
    } while (read > 0);
    EXPECT_EQ(length, kLength);
  }
}

static void ExpectOneRange(const nsACString& aText, uint32_t aBegin,
                           uint32_t aEnd) {
  ASSERT_TRUE(aText.isTainted());
  EXPECT_EQ(aText.Taint().begin()->begin(), aBegin);
  EXPECT_EQ((aText.Taint().end() - 1)->end(), aEnd);
}

// The text comes before its taint, which has to lie in it.
TEST(TestTaintStream, ReadToString)
{
  for (const int64_t count : {int64_t(-1), int64_t(kLength)}) {
    nsCOMPtr<nsIInputStream> stream;
    ASSERT_EQ(NS_NewByteInputStream(
                  getter_AddRefs(stream), mozilla::Span(kText, kLength),
                  NS_ASSIGNMENT_COPY,
                  SafeStringTaint(2, 9, TaintOperation("source"))),
              NS_OK);
    nsAutoCString text;
    ASSERT_EQ(NS_ReadInputStreamToString(stream, text, count), NS_OK);
    EXPECT_TRUE(text.EqualsASCII(kText));
    ExpectOneRange(text, 2, 9);
  }
}

TEST(TestTaintStream, DecodeToString)
{
  for (const char* bytes : {"abcdef", "abc\xff" "ef"}) {
    nsAutoCString source(bytes);
    source.AssignTaint(SafeStringTaint(1, 6, TaintOperation("source")));
    nsAutoCString text;
    ASSERT_TRUE(NS_SUCCEEDED(
        UTF_8_ENCODING->DecodeWithoutBOMHandling(source, text)));
    ExpectOneRange(text, 1, 6);
  }
}
