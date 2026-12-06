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

  let sinkOnly = ["sink", "only", "cookie"].join("_");
  sinkOnly.taint = [{
    begin: 0,
    end: sinkOnly.length,
    flow: [{operation: "document.cookie"}],
  }];
  assertEq(sinkOnly.taint.length, 1);
  assertEq(sinkOnly.taint[0].flow[0].operation, "document.cookie");
  let sinkOnlyTarget = {value: sinkOnly};
  sinkOnlyTarget[sinkOnly] = 1;
  assertEq(isInputObject(sinkOnlyTarget), false);

  let getterLiteral = {get [attackerString("getter")]() { return 1; }};
  assertEq(isInputObject(getterLiteral), true);
  let setterLiteral = {set [attackerString("setter")](v) {}};
  assertEq(isInputObject(setterLiteral), true);

  let emptyValueTaintedKey = {};
  emptyValueTaintedKey[attackerString("empty")] = "";
  assertEq(isInputObject(emptyValueTaintedKey), true);
  let emptyValueCleanKey = {};
  emptyValueCleanKey.a = "";
  assertEq(isInputObject(emptyValueCleanKey), false);
}

function testExclusionsAndZoneCapRecovery() {
  globalThis.fxExcludedTestProp = attackerString("global");
  try {
    assertEq(isInputObject(globalThis), false);
  } finally {
    delete globalThis.fxExcludedTestProp;
  }

  Object.prototype.fxExcludedProtoProp = attackerString("proto");
  try {
    assertEq(isInputObject(Object.prototype), false);
  } finally {
    delete Object.prototype.fxExcludedProtoProp;
  }

  const array = [];
  array[0] = attackerString("item");
  array[attackerString("prop")] = 1;
  assertEq(isInputObject(array), false);

  const unmarkedProto = {};
  Object.create(unmarkedProto);
  unmarkedProto.value = attackerString("protoValue");
  assertEq(isInputObject(unmarkedProto), false);

  if (typeof takeDroppedZoneMarkCount === "function") {
    gc();
    takeDroppedZoneMarkCount();
    const held = [];
    const payload = attackerString("cap");
    for (let i = 0; i < 4200; i++) {
      held.push({value: payload});
    }
    assertEq(isInputObject(held[held.length - 1]), false);
    assertEq(takeDroppedZoneMarkCount() > 0, true);
    held.length = 0;
    gc();
    assertEq(takeDroppedZoneMarkCount(), 0);
    const recovered = {value: payload};
    assertEq(isInputObject(recovered), true);
  }
}

function testContainedObjectDoesNotMark() {
  const markedChild = {value: attackerString("child")};
  assertEq(isInputObject(markedChild), true);
  assertEq(isInputObject({a: markedChild}), false);

  const assigned = {};
  assigned.a = markedChild;
  assertEq(isInputObject(assigned), false);

  const definedValue = {};
  Object.defineProperty(definedValue, "a", {value: markedChild});
  assertEq(isInputObject(definedValue), false);

  const markedWithCleanToString = {
    value: attackerString("hidden"),
    toString() { return "clean"; },
  };
  assertEq(isInputObject(markedWithCleanToString), true);

  const definedKey = {};
  Object.defineProperty(definedKey, markedWithCleanToString, {value: 1});
  assertEq(isInputObject(definedKey), false);

  const grouped = Object.groupBy([1], () => markedWithCleanToString);
  assertEq(isInputObject(grouped), false);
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
  assertEq(isInputObject(eval(attackerString('({"nested":{}})'))), false);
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
    testExclusionsAndZoneCapRecovery();
    testContainedObjectDoesNotMark();
    testJsonParse();
    testStringBearingClone();
  } finally {
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
