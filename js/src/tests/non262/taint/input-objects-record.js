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

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    internalReadSuppressionTest();
    getterTransparencyTest();
  } finally {
    setInputRecording(false);
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
