/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

function attackerString(text) {
  return String.tainted(text, "location.search");
}

function testKeyAndValueWrites() {
  let valueTarget = {};
  valueTarget.value = attackerString("payload");
  assertEq(isInputObject(valueTarget), true);

  let keyTarget = {};
  keyTarget[attackerString("dynamic")] = 1;
  assertEq(isInputObject(keyTarget), true);

  let computedLiteral = {[attackerString("computed")]: 1};
  assertEq(isInputObject(computedLiteral), true);

  let convertedKey = {toString() { return attackerString("converted"); }};
  let convertedTarget = {};
  convertedTarget[convertedKey] = 1;
  assertEq(isInputObject(convertedTarget), true);

  let reflectTarget = {};
  assertEq(Reflect.set(reflectTarget, attackerString("reflect"), 1), true);
  assertEq(isInputObject(reflectTarget), true);

  let receiver = {};
  assertEq(Reflect.set({}, attackerString("receiver"), 1, receiver), true);
  assertEq(isInputObject(receiver), true);

  let denseTarget = {0: "clean"};
  denseTarget[0] = attackerString("dense");
  assertEq(isInputObject(denseTarget), true);

  let sparseTarget = {};
  sparseTarget[10000] = attackerString("sparse");
  assertEq(isInputObject(sparseTarget), true);

  let literal = {value: attackerString("literal")};
  assertEq(isInputObject(literal), true);

  let defined = {};
  Object.defineProperty(defined, "value", {value: attackerString("defined")});
  assertEq(isInputObject(defined), true);

  let frozen = Object.freeze({});
  assertEq(Reflect.set(frozen, attackerString("rejected"), 1), false);
  assertEq(isInputObject(frozen), false);

  let unrelatedSource = {};
  unrelatedSource.value = String.tainted("safe", "manual taint source");
  unrelatedSource[String.tainted("safeKey", "manual taint source")] = 1;
  assertEq(isInputObject(unrelatedSource), false);
}

function testMarkedObjectValues() {
  const child = {fxdecoy: attackerString("1")};
  assertEq(isInputObject(child), true);

  const root = {filter: child};
  assertEq(isInputObject(root), true);
  setInputRecording(true);
  assertEq(root.redirect, undefined);
  assertEq(root.filter, child);
  const records = drainInputRecords().filter(record =>
    record.kind === "property");
  setInputRecording(false);
  assertEq(records.some(record => record.operation === "GetProp" &&
                                  record.key === "redirect" &&
                                  !record.present), true);
  assertEq(records.some(record => record.operation === "GetProp" &&
                                  record.key === "filter" &&
                                  record.present), true);

  const defined = {};
  Object.defineProperty(defined, "filter", {value: child});
  assertEq(isInputObject(defined), true);
  assertEq(isInputObject({filter: new Proxy(child, {})}), true);
  assertEq(isInputObject({filter: {fxdecoy: "1"}}), false);

  setInputObjectsEnabled(false);
  assertEq(isInputObject({filter: child}), false);
  setInputObjectsEnabled(true);
}

function testJsonParse() {
  let parsed = JSON.parse(attackerString('{"nested":{},"array":[{}]}'));
  assertEq(isInputObject(parsed), true);
  assertEq(isInputObject(parsed.nested), true);
  assertEq(isInputObject(parsed.array[0]), true);

  let revived = JSON.parse(attackerString('{"nested":{}}'), (key, value) => value);
  assertEq(isInputObject(revived), true);
  assertEq(isInputObject(revived.nested), true);

  assertEq(isInputObject(JSON.parse('{"nested":{}}')), false);
  assertEq(isInputObject(eval('({"nested":{}})')), false);
}

function testStringBearingClone() {
  let source = {value: attackerString("clone")};
  for (let scope of ["SameProcess", "DifferentProcess",
                     "DifferentProcessForIndexedDB"]) {
    let clone = deserialize(serialize(source, [], {scope}), {scope});
    assertEq(isInputObject(clone), true, scope);
    assertEq(clone.value, "clone", scope);
  }
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    testKeyAndValueWrites();
    testMarkedObjectValues();
    testJsonParse();
    testStringBearingClone();
  } finally {
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
