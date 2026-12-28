/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

function propertyRecords() {
  return drainInputRecords().filter(record => record.kind === "property");
}

function hasRecord(records, operation, key, present) {
  return records.some(record => record.operation === operation &&
                                record.key === key &&
                                record.present === present);
}

function testReads() {
  let object = {value: String.tainted("payload", "location.search")};
  assertEq(isInputObject(object), true);

  setInputRecording(true);
  let key = "value";
  let direct = object.value;
  let indexed = object[key];
  let absent = object.absent;
  let presentIn = "value" in object;
  let absentIn = "absent" in object;
  let presentOwn = Object.hasOwn(object, "value");
  let absentOwn = Object.hasOwn(object, "absent");
  let inheritedMethod = object.hasOwnProperty("value");
  let records = propertyRecords();
  setInputRecording(false);

  assertEq(direct, "payload");
  assertEq(indexed, "payload");
  assertEq(absent, undefined);
  assertEq(presentIn, true);
  assertEq(absentIn, false);
  assertEq(presentOwn, true);
  assertEq(absentOwn, false);
  assertEq(inheritedMethod, true);
  assertEq(hasRecord(records, "GetProp", "value", true), true);
  assertEq(hasRecord(records, "GetElem", "value", true), true);
  assertEq(hasRecord(records, "GetProp", "absent", false), true);
  assertEq(hasRecord(records, "In", "value", true), true);
  assertEq(hasRecord(records, "In", "absent", false), true);
  assertEq(hasRecord(records, "HasOwn", "value", true), true);
  assertEq(hasRecord(records, "HasOwn", "absent", false), true);
  assertEq(records.some(record => record.key === "hasOwnProperty"), false);
}

function testMarkedPrototype() {
  let prototype = {inherited: String.tainted("yes", "location.search")};
  let child = Object.create(prototype);
  setInputRecording(true);
  let hit = child.inherited;
  let miss = child.missing;
  let inHit = "inherited" in child;
  let inMiss = "missing" in child;
  let records = propertyRecords();
  setInputRecording(false);

  assertEq(hit, "yes");
  assertEq(miss, undefined);
  assertEq(inHit, true);
  assertEq(inMiss, false);
  assertEq(hasRecord(records, "GetProp", "inherited", true), true);
  assertEq(hasRecord(records, "GetProp", "missing", false), true);
  assertEq(hasRecord(records, "In", "inherited", true), true);
  assertEq(hasRecord(records, "In", "missing", false), true);
}

// A read is one of the first object of the chain that it passes whose names an
// attacker can have chosen, or else of the first one that holds an input.
function testMarkedPrototypeOfAnInput() {
  let query = Object.fromEntries([[String.tainted("view", "location.search"), 1]]);
  let page = {href: String.tainted("/x", "location.hash"), __proto__: query};
  setInputRecording(true);
  page.href;
  page.view;
  page.debug;
  "href" in page;
  "view" in page;
  "debug" in page;
  let records = propertyRecords();
  setInputRecording(false);
  assertEq(records.map(r => `${r.operation} ${r.key} ${r.taintSources}`).join(),
           "GetProp href location.hash,GetProp view location.search," +
           "GetProp debug location.search,In href location.hash," +
           "In view location.search,In debug location.search");
}

function testGetterTransparency() {
  let target = {secret: String.tainted("secret", "location.search")};
  let source = {get passthrough() { return target.secret; }};
  source[String.tainted("marker", "location.search")] = 1;
  setInputRecording(true);
  Object.assign({}, source);
  let records = propertyRecords();
  setInputRecording(false);

  assertEq(hasRecord(records, "GetProp", "secret", true), true);
  assertEq(records.some(record => record.key === "passthrough"), false);
  assertEq(records.some(record => record.key === "marker"), false);
}

function testDynamicPrefToggle() {
  let object = {value: String.tainted("payload", "location.search")};
  setInputObjectsEnabled(false);
  setInputRecording(true);
  let valueOff = object.value;
  let offRecords = propertyRecords();
  setInputRecording(false);
  assertEq(valueOff, "payload");
  assertEq(offRecords.length, 0);

  setInputObjectsEnabled(true);
  setInputRecording(true);
  let valueOn = object.value;
  let onRecords = propertyRecords();
  setInputRecording(false);
  assertEq(valueOn, "payload");
  assertEq(hasRecord(onRecords, "GetProp", "value", true), true);
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    testReads();
    testMarkedPrototype();
    testMarkedPrototypeOfAnInput();
    testGetterTransparency();
    testDynamicPrefToggle();
  } finally {
    setInputRecording(false);
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
