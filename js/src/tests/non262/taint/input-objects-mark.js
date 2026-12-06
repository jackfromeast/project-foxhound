/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

function attacker(value) {
  return String.tainted(value, "location.search");
}

function definePropertyMarkingTest() {
  const data = {};
  Object.defineProperty(data, attacker("data"), {
    value: 1,
    enumerable: true,
    configurable: true,
    writable: true,
  });
  assertEq(isInputObject(data), true);

  const accessor = {};
  Object.defineProperty(accessor, attacker("accessor"), {
    get() { return 1; },
  });
  assertEq(isInputObject(accessor), true);

  const generic = {};
  Object.defineProperty(generic, attacker("generic"), {configurable: true});
  assertEq(isInputObject(generic), true);

  const reflected = {};
  assertEq(Reflect.defineProperty(reflected, attacker("reflected"), {value: 1}),
           true);
  assertEq(isInputObject(reflected), true);

  const nonextensible = Object.preventExtensions({});
  assertEq(Reflect.defineProperty(nonextensible, attacker("failed"), {value: 1}),
           false);
  assertEq(isInputObject(nonextensible), false);
}

function definePropertiesMarkingTest() {
  const key = attacker("fromProperties");
  const descriptors = {[key]: {value: 1, enumerable: true}};
  assertEq(isInputObject(descriptors), true);

  const defined = Object.defineProperties({}, descriptors);
  assertEq(defined.fromProperties, 1);
  assertEq(isInputObject(defined), true);

  const created = Object.create(null, descriptors);
  assertEq(created.fromProperties, 1);
  assertEq(isInputObject(created), true);
}

function groupByMarkingTest() {
  const key = attacker("group");
  const grouped = Object.groupBy([1, 2], () => key);
  assertEq(grouped.group.length, 2);
  assertEq(isInputObject(grouped), true);
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    definePropertyMarkingTest();
    definePropertiesMarkingTest();
    groupByMarkingTest();
  } finally {
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
