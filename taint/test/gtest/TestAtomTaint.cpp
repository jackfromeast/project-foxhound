/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "gtest/gtest.h"

#include "mozilla/RefPtr.h"
#include "mozilla/StringBuffer.h"
#include "nsAtom.h"
#include "nsAttrValue.h"
#include "nsString.h"
#include "Taint.h"

namespace {

SafeStringTaint AtomTestTaint(uint32_t aLength) {
  TaintOperation op("atom test source");
  op.setSource();
  return SafeStringTaint(0, aLength, op);
}

// A string that holds an exactly sized buffer, as the HTML parser hands out.
void AssignNewBuffer(nsString& aString, const nsAString& aText,
                     const StringTaint& aTaint) {
  aString.Assign(
      mozilla::StringBuffer::Create(aText.BeginReading(), aText.Length(),
                                    aTaint),
      aText.Length());
}

}  // namespace

TEST(AtomTaint, AtomTakesOverOnlyAnUntaintedBuffer)
{
  constexpr auto kUntainted = u"foxhound-atom-test-untainted-buffer"_ns;
  nsString untainted;
  AssignNewBuffer(untainted, kUntainted, EmptyTaint);
  RefPtr<nsAtom> shared = NS_Atomize(untainted);
  EXPECT_EQ(untainted.GetStringBuffer(), shared->AsDynamic()->StringBuffer());

  constexpr auto kTainted = u"foxhound-atom-test-tainted-buffer"_ns;
  nsString tainted;
  AssignNewBuffer(tainted, kTainted, AtomTestTaint(kTainted.Length()));
  RefPtr<nsAtom> copied = NS_Atomize(tainted);
  EXPECT_NE(tainted.GetStringBuffer(), copied->AsDynamic()->StringBuffer());
  EXPECT_TRUE(tainted.isTainted());
  EXPECT_TRUE(tainted.GetStringBuffer()->isTainted());

  nsAutoString read;
  copied->ToString(read);
  EXPECT_TRUE(read.Equals(kTainted));
  EXPECT_FALSE(read.isTainted());
}

TEST(AtomTaint, AttrValueDoesNotWriteTaintIntoAnAtom)
{
  RefPtr<nsAtom> atom = NS_Atomize(u"foxhound-atom-test-attr-value"_ns);

  nsString untainted;
  atom->ToString(untainted);
  nsAttrValue untaintedValue;
  untaintedValue.SetTo(untainted);
  nsAutoString read;
  untaintedValue.ToString(read);
  EXPECT_EQ(atom->AsDynamic()->StringBuffer(), read.GetStringBuffer());

  nsString tainted;
  atom->ToString(tainted);
  tainted.AssignTaint(AtomTestTaint(tainted.Length()));
  nsAttrValue taintedValue;
  taintedValue.SetTo(tainted);
  taintedValue.ToString(read);
  EXPECT_TRUE(read.isTainted());

  untaintedValue.ToString(read);
  EXPECT_FALSE(read.isTainted());
  atom->ToString(read);
  EXPECT_FALSE(read.isTainted());
}
