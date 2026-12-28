/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "gtest/gtest.h"

#include "nsCOMPtr.h"
#include "nsIURI.h"
#include "nsNetUtil.h"
#include "nsString.h"

// The text that Resolve gives ends at a NUL, and so must its taint. Offsets
// count UTF-16 characters, and the one in front of the NUL has two bytes.
TEST(TestURLTaint, ResolveStopsAtNUL)
{
  nsCOMPtr<nsIURI> base;
  ASSERT_EQ(NS_NewURI(getter_AddRefs(base), "https://site.example/dir/"),
            NS_OK);
  nsAutoCString relative("\xC3\xA9\0bc"_ns);
  relative.Taint().overlay(0, 4, TaintOperation("source"));

  nsAutoCString out;
  ASSERT_EQ(base->Resolve(relative, out), NS_OK);
  EXPECT_STREQ(out.get(), "https://site.example/dir/\xC3\xA9");
  ASSERT_TRUE(out.isTainted());
  EXPECT_EQ(out.Taint().begin()->begin(), 25u);
  EXPECT_EQ((out.Taint().end() - 1)->end(), 26u);
}
