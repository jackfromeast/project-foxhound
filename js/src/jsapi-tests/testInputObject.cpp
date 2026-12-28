/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/HashTable.h"
#include "mozilla/ScopeExit.h"

#include "jsapi.h"
#include "jstaint.h"

#include "js/Array.h"
#include "js/PropertyAndElement.h"
#include "jsapi-tests/tests.h"
#include "vm/InputObject.h"

// An operation gives no source by itself.
static TaintOperation SourceOperation(const char* name) {
  TaintOperation operation(name);
  operation.setSource();
  return operation;
}

// Foxhound: a page can go over the names of an object thousands of times, so
// the names of one enumeration share one node of taint.
BEGIN_TEST(testInputObject_NamesShareOneNode) {
  const bool wasEnabled = JS::GetInputObjectsEnabled();
  JS::SetInputObjectsEnabled(true);
  auto restore = mozilla::MakeScopeExit(
      [wasEnabled] { JS::SetInputObjectsEnabled(wasEnabled); });

  JS::RootedString input(cx, JS_NewStringCopyZ(cx, "one,two,three"));
  CHECK(input);
  JS_SetStringTaint(cx, input,
                    SafeStringTaint(0, 13, SourceOperation("location.hash")));
  CHECK(JS_DefineProperty(cx, global, "input", input, JSPROP_ENUMERATE));
  EXEC("var o = {}; for (const name of input.split(',')) o[name] = 1;");

  CHECK(checkNames("Object.keys(o)", "Object.keys"));
  CHECK(checkNames("Object.getOwnPropertyNames(o)",
                   "Object.getOwnPropertyNames"));
  CHECK(checkNames("Reflect.ownKeys(o)", "Reflect.ownKeys"));
  CHECK(
      checkNames("Object.entries(o).map(entry => entry[0])", "Object.entries"));
  CHECK(
      checkNames("(() => { const names = []; for (const name in o) "
                 "names.push(name); return names; })()",
                 "for...in"));
  return true;
}

bool checkNames(const char* code, const char* operation) {
  JS::RootedValue names(cx);
  EVAL(code, &names);
  CHECK(names.isObject());
  JS::RootedObject array(cx, &names.toObject());
  uint32_t length;
  CHECK(JS::GetArrayLength(cx, array, &length));
  CHECK_EQUAL(length, 3u);

  TaintFlow first;
  JS::RootedValue name(cx);
  for (uint32_t i = 0; i < length; i++) {
    CHECK(JS_GetElement(cx, array, i, &name));
    CHECK(name.isString());
    const StringTaint& taint = JS_GetStringTaint(name.toString());
    CHECK(taint.hasTaint());
    const TaintFlow& flow = taint.begin()->flow();
    if (i == 0) {
      first = flow;
      CHECK(strcmp(flow.head()->operation().name(), operation) == 0);
    }
    CHECK(flow == first);
  }
  return true;
}
END_TEST(testInputObject_NamesShareOneNode)

// So do the parts of names of several inputs: one node for each input.
BEGIN_TEST(testInputObject_PartsShareNodes) {
  const bool wasEnabled = JS::GetInputObjectsEnabled();
  JS::SetInputObjectsEnabled(true);
  auto restore = mozilla::MakeScopeExit(
      [wasEnabled] { JS::SetInputObjectsEnabled(wasEnabled); });

  CHECK(defineInput("path", "location.pathname"));
  CHECK(defineInput("query", "location.search"));
  EXEC(
      "var o = {[('x' + path + query).repeat(25)]: 1, [path + query]: 2, "
      "plain: 3};");
  JS::RootedValue names(cx);
  EVAL("Object.keys(o)", &names);
  JS::RootedObject array(cx, &names.toObject());

  mozilla::HashSet<const TaintNode*> nodes;
  JS::RootedValue name(cx);
  uint32_t index = 0;
  for (const size_t wanted : {js::InputNames::MaxParts, size_t(2), size_t(0)}) {
    CHECK(JS_GetElement(cx, array, index++, &name));
    size_t ranges = 0;
    for (const TaintRange& range : JS_GetStringTaint(name.toString())) {
      ranges++;
      CHECK(nodes.put(range.flow().head()));
    }
    CHECK_EQUAL(ranges, wanted);
  }
  CHECK_EQUAL(nodes.count(), 2u);
  return true;
}

bool defineInput(const char* name, const char* source) {
  JS::RootedString text(cx, JS_NewStringCopyZ(cx, name));
  CHECK(text);
  JS_SetStringTaint(
      cx, text,
      SafeStringTaint(0, uint32_t(strlen(name)), SourceOperation(source)));
  CHECK(JS_DefineProperty(cx, global, name, text, JSPROP_ENUMERATE));
  return true;
}
END_TEST(testInputObject_PartsShareNodes)

// A text can have a mark that goes on behind its end. No listing gives that to
// a name.
BEGIN_TEST(testInputObject_MarkBehindTheEnd) {
  const bool wasEnabled = JS::GetInputObjectsEnabled();
  JS::SetInputObjectsEnabled(true);
  auto restore = mozilla::MakeScopeExit(
      [wasEnabled] { JS::SetInputObjectsEnabled(wasEnabled); });

  // A build with assertions stops where the text gets such a mark.
#ifndef DEBUG
  CHECK(checkMark(2, 40, 2, 7));
  CHECK(checkMark(20, 40, 0, 0));
#endif
  return true;
}

// The text "one two" has a mark at |begin|, and its name one at |wanted|.
bool checkMark(uint32_t begin, uint32_t end, uint32_t wanted,
               uint32_t wantedEnd) {
  JS::RootedString text(cx, JS_NewStringCopyZ(cx, "one two"));
  CHECK(text);
  JS_SetStringTaint(
      cx, text, SafeStringTaint(begin, end, SourceOperation("location.hash")));
  CHECK(JS_DefineProperty(cx, global, "text", text, JSPROP_ENUMERATE));
  JS::RootedValue name(cx);
  for (const char* code :
       {"Object.keys({[text]: 1})[0]",
        "Object.keys({own: 1, ...{[text]: 1}})[1]",
        "[...new Map([[text, 1]]).keys()][0]", "[...new Set([text])][0]"}) {
    EVAL(code, &name);
    const StringTaint& taint = JS_GetStringTaint(name.toString());
    CHECK_EQUAL(taint.hasTaint(), wantedEnd != 0);
    if (taint.hasTaint()) {
      CHECK_EQUAL(taint.begin()->begin(), wanted);
      CHECK_EQUAL(taint.begin()->end(), wantedEnd);
    }
  }
  return true;
}
END_TEST(testInputObject_MarkBehindTheEnd)
