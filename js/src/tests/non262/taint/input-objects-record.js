/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

function attacker(value) {
  return String.tainted(value, "location.search");
}

function marked(json) {
  const object = JSON.parse(attacker(json));
  assertEq(isInputObject(object), true);
  return object;
}

function propertyRecords(operation) {
  setInputRecording(true);
  operation();
  const records = drainInputRecords().filter(record => record.kind === "property");
  setInputRecording(false);
  return records;
}

function assertNoInternalReads(operation, name) {
  const records = propertyRecords(operation);
  assertEq(records.length, 0, name + ": " + JSON.stringify(records));
}

function assertGetterRead(operation, name) {
  const records = propertyRecords(operation);
  assertEq(records.filter(record => record.key === "secret").length, 1, name);
  assertEq(records.length, 1, name + ": " + JSON.stringify(records));
}

function internalReadSuppressionTest() {
  const source = marked('{"0":"a","fxdecoy":"1"}');
  assertNoInternalReads(() => Object.assign({}, source), "Object.assign");
  assertNoInternalReads(() => ({...source}), "spread fallback");
  assertNoInternalReads(() => Object.values(source), "Object.values");
  assertNoInternalReads(() => Object.entries(source), "Object.entries");
  assertNoInternalReads(() => JSON.stringify(source), "JSON.stringify");
  assertNoInternalReads(() => Promise.resolve(source), "Promise.resolve");

  const key = attacker("field");
  const descriptors = {[key]: {value: 1, enumerable: true}};
  assertEq(isInputObject(descriptors), true);
  assertNoInternalReads(() => Object.defineProperties({}, descriptors),
                        "Object.defineProperties");
  assertNoInternalReads(() => Object.groupBy([1, 2], () => attacker("group")),
                        "Object.groupBy");

  const accessorPlain = {[attacker("marker")]: 2};
  Object.defineProperty(accessorPlain, "computed", {
    enumerable: true,
    get() { return 1; },
  });
  assertNoInternalReads(() => Object.values(accessorPlain),
                        "Object.values native accessor");
  assertNoInternalReads(() => Object.entries(accessorPlain),
                        "Object.entries native accessor");
  assertNoInternalReads(() => serialize(accessorPlain),
                        "structuredClone accessor");

  const restSource = {0: 1, foo: 2};
  assertNoInternalReads(() => {
    const {[attacker("skip")]: skipped, ...rest} = restSource;
    assertEq(skipped, undefined);
    assertEq(rest.foo, 2);
  }, "object rest fallback excludedItems");
}

function getterTransparencyTest() {
  const lookup = marked('{"secret":1}');
  const source = marked('{"plain":1}');
  Object.defineProperty(source, "computed", {
    enumerable: true,
    get() { return lookup.secret; },
  });
  assertGetterRead(() => Object.assign({}, source), "Object.assign getter");
  assertGetterRead(() => ({...source}), "spread getter");
  assertGetterRead(() => Object.values(source), "Object.values getter");
  assertGetterRead(() => Object.entries(source), "Object.entries getter");
  assertGetterRead(() => serialize(source), "structuredClone getter");
  assertGetterRead(() => JSON.stringify(source), "JSON.stringify getter");

  const setterTarget = {
    set plain(value) { assertEq(value, 1); lookup.secret; },
  };
  const setterSource = marked('{"plain":1}');
  assertGetterRead(() => Object.assign(setterTarget, setterSource),
                   "Object.assign setter");

  const toJSON = marked('{"plain":1}');
  Object.defineProperty(toJSON, "toJSON", {
    value() { return {secret: lookup.secret}; },
  });
  assertGetterRead(() => JSON.stringify(toJSON), "toJSON call");

  const thenable = marked('{"plain":1}');
  Object.defineProperty(thenable, "then", {
    get() { lookup.secret; return undefined; },
  });
  assertGetterRead(() => Promise.resolve(thenable), "Promise then getter");

  const descriptors = marked('{"field":{"value":1}}');
  Object.defineProperty(descriptors, "field", {
    enumerable: true,
    get() { lookup.secret; return {value: 2}; },
  });
  assertGetterRead(() => Object.defineProperties({}, descriptors),
                   "Object.defineProperties getter");
}

function objectCreatePropagationTest() {
  const proto = marked('{"inherited":1}');
  const child = Object.create(proto);
  assertEq(isInputObject(child), true);
  child.own = 2;

  const records = propertyRecords(() => {
    assertEq(child.own, 2);
    assertEq(Object.hasOwn(child, "missing"), false);
    assertEq(child.inherited, 1);
    assertEq(child.hasOwnProperty("own"), true);
  });
  assertEq(records.some(r => r.operation === "GetProp" && r.key === "own" &&
                             r.present), true);
  assertEq(records.some(r => r.operation === "HasOwn" && r.key === "missing" &&
                             !r.present), true);
  assertEq(records.some(r => r.operation === "GetProp" &&
                             r.key === "inherited" && r.present), true);
  assertEq(records.some(r => r.key === "hasOwnProperty"), false);

  assertEq(isInputObject({...child}), true);
  assertEq(isInputObject(Object.assign({}, child)), true);

  setInputObjectsEnabled(false);
  const mid = Object.create(proto);
  assertEq(isInputObject(mid), false);
  setInputObjectsEnabled(true);
  const grand = Object.create(mid);
  assertEq(isInputObject(grand), true);
}

function groupByAndDefinePropertyKeyConversionTest() {
  let groupCalls = 0;
  const grouped = Object.groupBy([1, 2], (_, index) =>
    index === 0 ? "g" : {toString() { groupCalls++; return attacker("g"); }});
  assertEq(groupCalls, 1);
  assertEq(grouped.g.length, 2);
  assertEq(isInputObject(grouped), true);

  let cleanCalls = 0;
  const cleanGrouped = Object.groupBy([1, 2], (_, index) =>
    index === 0 ? "g" : {toString() { cleanCalls++; return "g"; }});
  assertEq(cleanCalls, 1);
  assertEq(isInputObject(cleanGrouped), false);

  let defineCalls = 0;
  const defined = {};
  Object.defineProperty(defined,
                        {toString() { defineCalls++; return attacker("k"); }},
                        {configurable: true});
  assertEq(defineCalls, 1);
  assertEq(isInputObject(defined), true);
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    internalReadSuppressionTest();
    getterTransparencyTest();
    objectCreatePropagationTest();
    groupByAndDefinePropertyKeyConversionTest();
  } finally {
    setInputRecording(false);
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
