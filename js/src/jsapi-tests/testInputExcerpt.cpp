/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/ScopeExit.h"

#include <string>

#include "jsapi.h"
#include "jstaint.h"

#include "js/friend/TaintInputReport.h"
#include "jsapi-tests/tests.h"
#include "vm/StringType.h"

static size_t lastBegin;
static size_t lastLength;
static uint32_t records;

static void NoteRecord(JSContext* cx, const JS::InputRecord& record) {
  records++;
  lastBegin = record.valueBegin;
  lastLength = record.valueLength;
}

// Foxhound: the excerpt of a record begins shortly before the first range of
// the input. It has to stay within the text, also when a fault elsewhere gave
// the text a range behind its end.
BEGIN_TEST(testInputExcerpt_RangesBehindTheEnd) {
  const bool wasEnabled = JS::GetInputComparisonsEnabled();
  const JS::InputReportCallbacks* before = JS::GetInputReportCallbacks(cx);
  const JS::InputReportCallbacks callbacks{NoteRecord, nullptr};
  JS::SetInputReportCallbacks(cx, &callbacks);
  JS::SetInputComparisonsEnabled(true);
  auto restore = mozilla::MakeScopeExit([&] {
    JS::SetInputComparisonsEnabled(wasEnabled);
    JS::SetInputReportCallbacks(cx, before);
  });

  // The text has 200 characters.
  CHECK(excerptOf(150));
  CHECK_EQUAL(lastBegin, 118u);
  CHECK_EQUAL(lastLength, 82u);
  for (const uint32_t begin : {199u, 200u, 201u, 232u, 233u, 100000u}) {
    CHECK(excerptOf(begin));
    CHECK(lastBegin < 200);
    CHECK(lastLength <= 200 - lastBegin);
  }
  return true;
}

bool excerptOf(uint32_t begin) {
  records = 0;
  JS::RootedString text(cx,
                        JS_NewStringCopyZ(cx, std::string(200, 'a').c_str()));
  CHECK(text);
  TaintOperation operation("location.hash");
  operation.setSource();
  // JS_SetStringTaint takes no such range.
  text->taint() = SafeStringTaint(begin, begin + 10, operation);
  CHECK(JS_DefineProperty(cx, global, "text", text, JSPROP_ENUMERATE));
  EXEC("text === 'another';");
  CHECK_EQUAL(records, 1u);
  return true;
}
END_TEST(testInputExcerpt_RangesBehindTheEnd)
