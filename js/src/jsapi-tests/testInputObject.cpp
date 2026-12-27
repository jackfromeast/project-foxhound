/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/ScopeExit.h"

#include "jsapi.h"
#include "jstaint.h"

#include "js/Array.h"
#include "js/PropertyAndElement.h"
#include "jsapi-tests/tests.h"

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
