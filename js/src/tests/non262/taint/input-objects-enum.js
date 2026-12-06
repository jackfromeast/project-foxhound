/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

function flowSources(str) {
  const names = [];
  for (const range of str.taint) {
    for (const op of range.flow) {
      names.push(op.operation);
    }
  }
  return names;
}

function assertHasSource(str, source, label) {
  assertTainted(str);
  const names = flowSources(str);
  assertEq(names.includes(source), true,
           label + ": expected " + source + " in " + JSON.stringify(names));
}

function testBasicEnumerationAndAtomIsolation() {
  const obj = JSON.parse(
      String.tainted('{"foo":1,"ix":2,"lk":3,"0":"z","":4}', "location.search"));
  const sym = Symbol("local");
  obj[sym] = 5;
  Object.defineProperty(obj, "hidden", {value: 6, enumerable: false});

  const keys = Object.keys(obj);
  assertEq(keys.length, 5);
  for (const k of keys) {
    if (k === "") {
      assertNotTainted(k);
    } else {
      assertHasSource(k, "location.search", "Object.keys(" + k + ")");
    }
  }

  const entries = Object.entries(obj);
  assertEq(entries.length, 5);
  for (const [k] of entries) {
    if (k === "") {
      assertNotTainted(k);
    } else {
      assertHasSource(k, "location.search", "Object.entries(" + k + ")");
    }
  }

  const names = Object.getOwnPropertyNames(obj);
  assertEq(names.includes("hidden"), true);
  for (const k of names) {
    if (k === "") {
      assertNotTainted(k);
    } else {
      assertHasSource(k, "location.search", "getOwnPropertyNames(" + k + ")");
    }
  }

  const ownKeys = Reflect.ownKeys(obj);
  assertEq(ownKeys.includes(sym), true);
  for (const k of ownKeys) {
    if (typeof k === "symbol" || k === "") {
      if (typeof k === "string") {
        assertNotTainted(k);
      }
    } else {
      assertHasSource(k, "location.search", "Reflect.ownKeys(" + k + ")");
    }
  }

  const forInKeys = [];
  for (const k in obj) {
    forInKeys.push(k);
    if (k === "") {
      assertNotTainted(k);
    } else {
      assertHasSource(k, "location.search", "for...in(" + k + ")");
    }
  }
  assertEq(forInKeys.length, 5);

  // Atom isolation: matching literal keys remain untainted.
  assertNotTainted("foo");
  assertNotTainted("ix");
  assertNotTainted("lk");
  assertNotTainted("0");
  assertNotTainted("hidden");
  assertNotTainted("");
}

function testDeleteDuringForIn() {
  const obj = JSON.parse(
      String.tainted('{"a":1,"b":2,"c":3}', "location.search"));
  const seen = [];
  for (const k in obj) {
    assertHasSource(k, "location.search", "for...in delete " + k);
    seen.push(k);
    if (k === "a") {
      delete obj.b;
    }
  }
  assertEq(seen.join(","), "a,c");
}

function testSameShapeDistinctFlows() {
  const fromSearch = {};
  fromSearch[String.tainted("alpha", "location.search")] = 1;
  fromSearch.beta = 2;

  const fromHash = {};
  fromHash[String.tainted("alpha", "location.hash")] = 1;
  fromHash.beta = 2;

  function keysLoop(o) {
    let last = "";
    for (const k of Object.keys(o)) {
      last = k;
    }
    return last;
  }

  function forInLoop(o) {
    let last = "";
    for (const k in o) {
      last = k;
    }
    return last;
  }

  // Warm with unmarked object of matching property names first.
  const clean = {alpha: 1, beta: 2};
  for (let i = 0; i < 3000; i++) {
    assertNotTainted(keysLoop(clean));
    assertNotTainted(forInLoop(clean));
  }

  for (let i = 0; i < 200; i++) {
    const ks = keysLoop(fromSearch);
    const kh = keysLoop(fromHash);
    assertHasSource(ks, "location.search", "warm keys search");
    assertEq(flowSources(ks).includes("location.hash"), false);
    assertHasSource(kh, "location.hash", "warm keys hash");
    assertEq(flowSources(kh).includes("location.search"), false);

    const fs = forInLoop(fromSearch);
    const fh = forInLoop(fromHash);
    assertHasSource(fs, "location.search", "warm for-in search");
    assertEq(flowSources(fs).includes("location.hash"), false);
    assertHasSource(fh, "location.hash", "warm for-in hash");
    assertEq(flowSources(fh).includes("location.search"), false);
  }
  assertNotTainted("alpha");
  assertNotTainted("beta");
}

function testPrototypeChainAndWrappers() {
  const markedProto = JSON.parse(String.tainted('{"inherited":1}', "location.hash"));
  const child = Object.setPrototypeOf({own: 1}, markedProto);
  assertEq(isInputObject(child), false);

  // Own-key APIs on unmarked child remain untainted.
  for (const k of Object.keys(child)) {
    assertNotTainted(k);
  }
  // for...in observes the marked prototype on the chain.
  const seen = [];
  for (const k in child) {
    assertHasSource(k, "location.hash", "proto for...in " + k);
    seen.push(k);
  }
  assertEq(seen.join(","), "own,inherited");

  // Empty marked prototype where ProtoMayHaveEnumerableProperties is false
  // must still disable iterator indices so IndicesAreValid never asserts.
  const emptyMarkedProto = JSON.parse(String.tainted("{}", "location.search"));
  const childOfEmpty = Object.setPrototypeOf({onlyOwn: 1}, emptyMarkedProto);
  for (const k in childOfEmpty) {
    assertHasSource(k, "location.search", "empty proto for...in " + k);
  }

  // Same-realm scripted Proxy and cross-compartment wrapper.
  const target = JSON.parse(String.tainted('{"p":1}', "location.search"));
  const proxy = new Proxy(target, {});
  assertHasSource(Object.keys(proxy)[0], "location.search", "proxy Object.keys");
  assertHasSource(Object.entries(proxy)[0][0], "location.search", "proxy Object.entries");
  for (const k in proxy) {
    assertHasSource(k, "location.search", "proxy for...in");
  }

  const other = newGlobal({newCompartment: true});
  other.eval('var remote = JSON.parse(String.tainted(\'{"r":1}\', "location.search"));');
  assertHasSource(Object.keys(other.remote)[0], "location.search", "CCW Object.keys");
  assertHasSource(Object.entries(other.remote)[0][0], "location.search", "CCW Object.entries");
  for (const k in other.remote) {
    assertHasSource(k, "location.search", "CCW for...in");
  }
}

function testFromEntriesAndQsIdiom() {
  const numeric = JSON.parse(String.tainted('{"count":1}', "location.search"));
  const rebuilt = Object.fromEntries(Object.entries(numeric));
  assertEq(isInputObject(rebuilt), true);

  // Matches qs.parse("filter[fxdecoy]=1") reconstructing via Object.keys(tempObj).
  const tempObj = {};
  tempObj[String.tainted("filter[fxdecoy]", "location.search")] =
      String.tainted("1", "location.search");
  const out = {};
  for (const rawKey of Object.keys(tempObj)) {
    const bracket = rawKey.indexOf("[");
    const outerKey = rawKey.slice(0, bracket);
    const innerKey = rawKey.slice(bracket + 1, -1);
    const inner = {};
    inner[innerKey] = tempObj[rawKey];
    out[outerKey] = inner;
  }
  assertEq(isInputObject(out), true);
  assertEq(isInputObject(out.filter), true);

  setInputRecording(true);
  const redirect = out.redirect;
  const records = drainInputRecords().filter(r => r.kind === "property");
  setInputRecording(false);
  assertEq(redirect, undefined);
  assertEq(records.some(r => r.key === "redirect" && r.present === false), true);
}

function testPrefToggleNoStaleIteratorCache() {
  const obj = JSON.parse(String.tainted('{"toggleKey":1}', "location.search"));
  setInputObjectsEnabled(false);
  try {
    assertNotTainted(Object.keys(obj)[0]);
    for (const k in obj) {
      assertNotTainted(k);
    }
  } finally {
    setInputObjectsEnabled(true);
  }
  assertHasSource(Object.keys(obj)[0], "location.search", "re-enabled Object.keys");
  for (const k in obj) {
    assertHasSource(k, "location.search", "re-enabled for...in");
  }
}

function runGcEnumSlice() {
  for (let i = 0; i < 10; i++) {
    const o = JSON.parse(
        String.tainted('{"k1":1,"k2":2,"0":3,"":4}', "location.search"));
    const ks = Object.keys(o);
    assertEq(ks.length, 4);
    assertHasSource(ks[0], "location.search", "gc keys");
    const es = Object.entries(o);
    assertHasSource(es[0][0], "location.search", "gc entries");
    const ns = Object.getOwnPropertyNames(o);
    assertHasSource(ns[0], "location.search", "gc names");
    const rk = Reflect.ownKeys(o);
    assertHasSource(rk[0], "location.search", "gc ownKeys");
    for (const k in o) {
      if (k !== "") {
        assertHasSource(k, "location.search", "gc for...in");
      }
    }
  }
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    testBasicEnumerationAndAtomIsolation();
    testDeleteDuringForIn();
    testSameShapeDistinctFlows();
    testPrototypeChainAndWrappers();
    testFromEntriesAndQsIdiom();
    testPrefToggleNoStaleIteratorCache();
    runGcEnumSlice();
    if (typeof gczeal === "function") {
      for (const mode of [2, 10, 14, 19]) {
        gczeal(mode, 1);
        try {
          runGcEnumSlice();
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
