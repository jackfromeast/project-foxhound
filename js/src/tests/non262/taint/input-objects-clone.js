/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

const SCTAG_HEADER = 0xFFF10000;
const SCTAG_STRING = 0xFFFF0004;
const SCTAG_ARRAY_OBJECT = 0xFFFF0007;
const SCTAG_OBJECT_OBJECT = 0xFFFF0008;
const SCTAG_BACK_REFERENCE_OBJECT = 0xFFFF000D;
const SCTAG_END_OF_KEYS = 0xFFFF0013;
const SCTAG_INPUT_OBJECT_MARK = 0xFFFF7F01;
const DIFFERENT_PROCESS = 2;

function attacker(value, source = "location.search") {
  return String.tainted(value, source);
}

function roundTrip(value, scope = "DifferentProcess") {
  const buf = serialize(value, [], {scope});
  return deserialize(buf, {scope});
}

function bufferContainsTag(buf, tag) {
  const words = new Uint32Array(buf.arraybuffer);
  for (let i = 1; i < words.length; i += 2) {
    if (words[i] === tag) {
      return true;
    }
  }
  return false;
}

function readRaw(words) {
  const buf = serialize("", [], {scope: "DifferentProcess"});
  buf.arraybuffer = words.buffer;
  return deserialize(buf, {scope: "DifferentProcess"});
}

function assertRawFails(words, expectedSubstring, label) {
  let err = "no error";
  try {
    readRaw(words);
  } catch (e) {
    err = String(e);
  }
  assertEq(err.includes(expectedSubstring), true,
           label + ": got " + err);
}

function testNonStringAndCyclicClones() {
  for (const scope of ["SameProcess", "DifferentProcess"]) {
    const emptyObj = JSON.parse(attacker("{}"));
    const clonedEmpty = roundTrip(emptyObj, scope);
    assertEq(isInputObject(clonedEmpty), true, scope + " empty {}");

    const numObj = JSON.parse(attacker('{"count":1}'));
    const clonedNum = roundTrip(numObj, scope);
    assertEq(isInputObject(clonedNum), true, scope + " numeric {}");
    assertEq(clonedNum.count, 1);

    const cyclicObj = JSON.parse(attacker('{"a":1}'));
    cyclicObj.self = cyclicObj;
    const clonedCyclic = roundTrip(cyclicObj, scope);
    assertEq(isInputObject(clonedCyclic), true, scope + " cyclic {}");
    assertEq(clonedCyclic.self, clonedCyclic);
    assertEq(clonedCyclic.a, 1);

    const emptyMap = new Map();
    emptyMap.set(attacker("tmp"), 1);
    emptyMap.clear();
    const clonedEmptyMap = roundTrip(emptyMap, scope);
    assertEq(isInputObject(clonedEmptyMap), true, scope + " empty Map");
    assertEq(clonedEmptyMap.size, 0);

    const cyclicMap = new Map();
    cyclicMap.set(attacker("tmp"), 1);
    cyclicMap.delete("tmp");
    cyclicMap.set(1, 2);
    cyclicMap.set("self", cyclicMap);
    const clonedCyclicMap = roundTrip(cyclicMap, scope);
    assertEq(isInputObject(clonedCyclicMap), true, scope + " cyclic Map");
    assertEq(clonedCyclicMap.get(1), 2);
    assertEq(clonedCyclicMap.get("self"), clonedCyclicMap);

    const emptySet = new Set([attacker("tmp")]);
    emptySet.clear();
    const clonedEmptySet = roundTrip(emptySet, scope);
    assertEq(isInputObject(clonedEmptySet), true, scope + " empty Set");
    assertEq(clonedEmptySet.size, 0);

    const cyclicSet = new Set([attacker("tmp")]);
    cyclicSet.delete("tmp");
    cyclicSet.add(1);
    cyclicSet.add(cyclicSet);
    const clonedCyclicSet = roundTrip(cyclicSet, scope);
    assertEq(isInputObject(clonedCyclicSet), true, scope + " cyclic Set");
    assertEq(clonedCyclicSet.has(1), true);
    assertEq(clonedCyclicSet.has(clonedCyclicSet), true);

    // Nested inside an unmarked Array container.
    const arr = roundTrip([emptyObj, emptyMap, emptySet], scope);
    assertEq(isInputObject(arr), false);
    assertEq(isInputObject(arr[0]), true);
    assertEq(isInputObject(arr[1]), true);
    assertEq(isInputObject(arr[2]), true);
  }

  // Cross-realm CCW serialization.
  const other = newGlobal({newCompartment: true});
  other.eval('var remote = JSON.parse(String.tainted("{\\"n\\":7}", "location.hash"));');
  const clonedRemote = roundTrip(other.remote, "DifferentProcess");
  assertEq(isInputObject(clonedRemote), true);
  assertEq(clonedRemote.n, 7);

  // The mask of a cookie survives SCTAG_INPUT_OBJECT_MARK, so that a number in
  // its place is hidden, and the name still tells its own input.
  const mixed = {[attacker("q", "location.search")]: 1};
  mixed.c = attacker("secret", "document.cookie");
  mixed.c = 2;
  const clonedMixed = roundTrip(mixed, "DifferentProcess");
  assertEq(isInputObject(clonedMixed), true);
  const k = Object.keys(clonedMixed)[0];
  assertTainted(k);
  const sourcesOf = text => text.taint.map(({flow}) => flow.at(-1).operation).join();
  assertEq(sourcesOf(k), "location.search");
  setInputRecording(true);
  clonedMixed.c;
  const [{taintSources, value}] = drainInputRecords();
  setInputRecording(false);
  assertEq(`${taintSources} ${value}`, "document.cookie,location.search undefined");
}

function testPrefOffSkip() {
  const emptyObj = JSON.parse(attacker('{"x":1}'));
  emptyObj.self = emptyObj;
  const numMap = new Map([[attacker("tmp"), 1]]);
  numMap.clear();
  numMap.set(3, 4);
  const numSet = new Set([attacker("tmp")]);
  numSet.clear();
  numSet.add(5);

  const buf = serialize({o: emptyObj, m: numMap, s: numSet}, [],
                        {scope: "DifferentProcess"});
  assertEq(bufferContainsTag(buf, SCTAG_INPUT_OBJECT_MARK), true);

  setInputObjectsEnabled(false);
  try {
    const out = deserialize(buf, {scope: "DifferentProcess"});
    assertEq(isInputObject(out.o), false);
    assertEq(out.o.self, out.o);
    assertEq(out.o.x, 1);
    assertEq(isInputObject(out.m), false);
    assertEq(out.m.get(3), 4);
    assertEq(isInputObject(out.s), false);
    assertEq(out.s.has(5), true);
  } finally {
    setInputObjectsEnabled(true);
  }
}

function testIndexedDBScopeOmitsMarkTag() {
  const scope = "DifferentProcessForIndexedDB";
  const emptyObj = JSON.parse(attacker("{}"));
  const emptyBuf = serialize(emptyObj, [], {scope});
  assertEq(bufferContainsTag(emptyBuf, SCTAG_INPUT_OBJECT_MARK), false);
  assertEq(isInputObject(deserialize(emptyBuf, {scope})), false);

  // String-bearing Map (value-tainted and key-tainted) and Set still mark on read.
  const valMap = new Map([["k", attacker("v")]]);
  const valMapBuf = serialize(valMap, [], {scope});
  assertEq(bufferContainsTag(valMapBuf, SCTAG_INPUT_OBJECT_MARK), false);
  assertEq(isInputObject(deserialize(valMapBuf, {scope})), true);

  const keyMap = new Map([[attacker("mx"), 1]]);
  const keyMapBuf = serialize(keyMap, [], {scope});
  assertEq(bufferContainsTag(keyMapBuf, SCTAG_INPUT_OBJECT_MARK), false);
  assertEq(isInputObject(deserialize(keyMapBuf, {scope})), true);

  const taintedSet = new Set([attacker("sx")]);
  const setBuf = serialize(taintedSet, [], {scope});
  assertEq(bufferContainsTag(setBuf, SCTAG_INPUT_OBJECT_MARK), false);
  assertEq(isInputObject(deserialize(setBuf, {scope})), true);
}

function testMalformedWireValidation() {
  const validMask = 1;
  // Valid crafted empty object buffer sanity check.
  const validBuf = new Uint32Array([
    DIFFERENT_PROCESS, SCTAG_HEADER,
    validMask, SCTAG_INPUT_OBJECT_MARK,
    0, SCTAG_OBJECT_OBJECT,
    0, SCTAG_END_OF_KEYS,
  ]);
  const okObj = readRaw(validBuf);
  assertEq(isInputObject(okObj), true);

  // Zero mask.
  assertRawFails(new Uint32Array([
    DIFFERENT_PROCESS, SCTAG_HEADER,
    0, SCTAG_INPUT_OBJECT_MARK,
    0, SCTAG_OBJECT_OBJECT,
    0, SCTAG_END_OF_KEYS,
  ]), "invalid input object mark", "zero mask");

  // Bit 23 (above 23-entry kAttackerSources).
  assertRawFails(new Uint32Array([
    DIFFERENT_PROCESS, SCTAG_HEADER,
    1 << 23, SCTAG_INPUT_OBJECT_MARK,
    0, SCTAG_OBJECT_OBJECT,
    0, SCTAG_END_OF_KEYS,
  ]), "invalid input object mark", "bit 23 mask");

  // All-ones mask.
  assertRawFails(new Uint32Array([
    DIFFERENT_PROCESS, SCTAG_HEADER,
    0xFFFFFFFF, SCTAG_INPUT_OBJECT_MARK,
    0, SCTAG_OBJECT_OBJECT,
    0, SCTAG_END_OF_KEYS,
  ]), "invalid input object mark", "0xFFFFFFFF mask");

  // Stacked SCTAG_INPUT_OBJECT_MARK.
  assertRawFails(new Uint32Array([
    DIFFERENT_PROCESS, SCTAG_HEADER,
    validMask, SCTAG_INPUT_OBJECT_MARK,
    validMask, SCTAG_INPUT_OBJECT_MARK,
    0, SCTAG_OBJECT_OBJECT,
    0, SCTAG_END_OF_KEYS,
  ]), "unexpected tag after input object mark", "stacked mark");

  // Followed by Array tag.
  assertRawFails(new Uint32Array([
    DIFFERENT_PROCESS, SCTAG_HEADER,
    validMask, SCTAG_INPUT_OBJECT_MARK,
    0, SCTAG_ARRAY_OBJECT,
    0, SCTAG_END_OF_KEYS,
  ]), "unexpected tag after input object mark", "array tag");

  // Followed by back-reference tag.
  assertRawFails(new Uint32Array([
    DIFFERENT_PROCESS, SCTAG_HEADER,
    validMask, SCTAG_INPUT_OBJECT_MARK,
    0, SCTAG_BACK_REFERENCE_OBJECT,
  ]), "unexpected tag after input object mark", "backref tag");

  // Followed by string tag.
  assertRawFails(new Uint32Array([
    DIFFERENT_PROCESS, SCTAG_HEADER,
    validMask, SCTAG_INPUT_OBJECT_MARK,
    0x80000001, SCTAG_STRING,
    97, 0,
  ]), "unexpected tag after input object mark", "string tag");

  // Truncated after mark tag.
  assertRawFails(new Uint32Array([
    DIFFERENT_PROCESS, SCTAG_HEADER,
    validMask, SCTAG_INPUT_OBJECT_MARK,
  ]), "Error", "truncated");

  // Validation still rejects malformed buffers when pref is OFF.
  setInputObjectsEnabled(false);
  try {
    assertRawFails(new Uint32Array([
      DIFFERENT_PROCESS, SCTAG_HEADER,
      0, SCTAG_INPUT_OBJECT_MARK,
      0, SCTAG_OBJECT_OBJECT,
      0, SCTAG_END_OF_KEYS,
    ]), "invalid input object mark", "pref-off zero mask");
    assertRawFails(new Uint32Array([
      DIFFERENT_PROCESS, SCTAG_HEADER,
      validMask, SCTAG_INPUT_OBJECT_MARK,
      0, SCTAG_ARRAY_OBJECT,
      0, SCTAG_END_OF_KEYS,
    ]), "unexpected tag after input object mark", "pref-off array tag");
  } finally {
    setInputObjectsEnabled(true);
  }
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    testNonStringAndCyclicClones();
    testPrefOffSkip();
    testIndexedDBScopeOmitsMarkTag();
    testMalformedWireValidation();
    if (typeof gczeal === "function") {
      for (const mode of [2, 14]) {
        gczeal(mode, 1);
        try {
          const cyclic = JSON.parse(attacker('{"n":1}'));
          cyclic.self = cyclic;
          const out = roundTrip(cyclic, "DifferentProcess");
          assertEq(isInputObject(out), true);
          assertEq(out.self, out);
        } finally {
          gczeal(0);
        }
      }
    }
  } finally {
    setInputRecording(false);
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
