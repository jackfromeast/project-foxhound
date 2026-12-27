/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

function attacker(value, source = "location.search") {
  return String.tainted(value, source);
}

function capturePropertyRecords(fn) {
  setInputRecording(true);
  try {
    fn();
    return drainInputRecords().filter(r => r.kind === "property");
  } finally {
    setInputRecording(false);
  }
}

function hasSource(str, source) {
  return str.taint.some(r => r.flow.some(op => op.operation === source));
}

function testMarkingAndPropagation() {
  // Non-attacker sources never mark.
  const nonAttackerMap = new Map([[String.tainted("k"), String.tainted("v", "fetch.text()")]]);
  assertEq(isInputObject(nonAttackerMap), false);
  const nonAttackerSet = new Set([String.tainted("k", "fetch.text()")]);
  assertEq(isInputObject(nonAttackerSet), false);

  // Map.set marking via key and via value.
  const byKey = new Map();
  byKey.set(attacker("mx"), 1);
  assertEq(isInputObject(byKey), true);

  const byVal = new Map();
  byVal.set("mx", attacker("val"));
  assertEq(isInputObject(byVal), true);

  // Set.add marking.
  const setByVal = new Set();
  setByVal.add(attacker("sx"));
  assertEq(isInputObject(setByVal), true);

  // Map.getOrInsert: existing entry does NOT mark; missing entry DOES mark.
  const upsertClean = new Map([["existing", 1]]);
  assertEq(upsertClean.getOrInsert("existing", attacker("ignored")), 1);
  assertEq(isInputObject(upsertClean), false);
  assertEq(upsertClean.getOrInsert("added", attacker("inserted")), "inserted");
  assertEq(isInputObject(upsertClean), true);

  const upsertByKey = new Map();
  upsertByKey.getOrInsert(attacker("fresh"), 7);
  assertEq(isInputObject(upsertByKey), true);

  // Constructor fast paths: packed array, Object.entries(marked), Map/Set copy.
  const fromArray = new Map([[attacker("a"), 1]]);
  assertEq(isInputObject(fromArray), true);

  const numericObj = JSON.parse(attacker('{"mz":42}'));
  const fromEntries = new Map(Object.entries(numericObj));
  assertEq(isInputObject(fromEntries), true);

  const emptyMarkedMap = new Map();
  emptyMarkedMap.set(attacker("tmp"), 1);
  emptyMarkedMap.clear();
  assertEq(isInputObject(emptyMarkedMap), true);
  assertEq(isInputObject(new Map(emptyMarkedMap)), true);

  const fromSetArray = new Set([attacker("sx")]);
  assertEq(isInputObject(fromSetArray), true);
  const emptyMarkedSet = new Set([attacker("tmp")]);
  emptyMarkedSet.clear();
  assertEq(isInputObject(emptyMarkedSet), true);
  assertEq(isInputObject(new Set(emptyMarkedSet)), true);

  // Cross-realm CCW Map/Set copies.
  const other = newGlobal({newCompartment: true});
  other.eval(`
    var rm = new Map();
    rm.set(String.tainted("k", "location.hash"), 1);
    rm.clear();
    var rs = new Set([String.tainted("k", "location.hash")]);
    rs.clear();
  `);
  assertEq(isInputObject(new Map(other.rm)), true);
  assertEq(isInputObject(new Set(other.rs)), true);
}

function testLookupRecordingAndKeyTypes() {
  const map = new Map();
  map.set(attacker("present"), "value");
  map.set("undefKey", undefined);
  map.set(0, "zero");
  map.set(-7, "neg");
  map.set(42, "num");

  const records = capturePropertyRecords(() => {
    assertEq(map.get("present"), "value");
    assertEq(map.get("undefKey"), undefined);
    assertEq(map.get("missing"), undefined);
    assertEq(map.get("then"), undefined);
    assertEq(map.has("present"), true);
    assertEq(map.has("absent"), false);
    assertEq(map.getOrInsert("present", "newVal"), "value");
    assertEq(map.getOrInsert("inserted", "defaultVal"), "defaultVal");
    assertEq(map.get(-0), "zero");
    assertEq(map.get(-7), "neg");
    assertEq(map.get(42.0), "num");

    // Non-string, non-int32 keys are skipped safely.
    map.get({});
    map.get(Symbol("sym"));
    map.get(null);
    map.get(undefined);
    map.get(true);
    map.get(1.5);
    map.get(NaN);
    map.has({});
    map.has(Symbol("sym"));

    // Missing expando property on a Map does not emit source: "object".
    void map.nonexistentExpando;
  });

  const find = (source, op, key, present) =>
    records.find(r => r.source === source && r.operation === op &&
                      r.key === key && r.present === present);

  assertEq(Boolean(find("Map", "MapGet", "present", true)), true);
  assertEq(Boolean(find("Map", "MapGet", "undefKey", true)), true);
  assertEq(Boolean(find("Map", "MapGet", "missing", false)), true);
  assertEq(Boolean(find("Map", "MapGet", "then", false)), true);
  assertEq(Boolean(find("Map", "MapHas", "present", true)), true);
  assertEq(Boolean(find("Map", "MapHas", "absent", false)), true);
  assertEq(Boolean(find("Map", "MapGet", "inserted", false)), true);
  assertEq(Boolean(find("Map", "MapGet", "0", true)), true);
  assertEq(Boolean(find("Map", "MapGet", "-7", true)), true);
  assertEq(Boolean(find("Map", "MapGet", "42", true)), true);
  assertEq(records.filter(r => r.source === "object").length, 0);
  // Expect exact count: 11 recorded lookups (present hit twice via get + getOrInsert).
  assertEq(records.length, 11, JSON.stringify(records));

  const set = new Set([attacker("sx"), 9]);
  const setRecords = capturePropertyRecords(() => {
    assertEq(set.has("sx"), true);
    assertEq(set.has("sy"), false);
    assertEq(set.has(9), true);
    set.has({});
    set.has(Symbol("s"));
    set.has(null);
    set.has(undefined);
    set.has(false);
    set.has(2.5);
    void set.nonexistentExpando;
  });
  assertEq(setRecords.length, 3, JSON.stringify(setRecords));
  assertEq(setRecords[0].source, "Set");
  assertEq(setRecords[0].operation, "SetHas");
  assertEq(setRecords[0].key, "sx");
  assertEq(setRecords[0].present, true);
  assertEq(setRecords[1].key, "sy");
  assertEq(setRecords[1].present, false);
  assertEq(setRecords[2].key, "9");
  assertEq(setRecords[2].present, true);
}

function testMapGroupBySuppressionAndCollision() {
  let grouped;
  const recs1 = capturePropertyRecords(() => {
    grouped = Map.groupBy([1, 2, 3], () => attacker("bucket"));
  });
  assertEq(isInputObject(grouped), true);
  assertEq(grouped.get("bucket").length, 3);
  assertEq(recs1.length, 0, "Map.groupBy must suppress internal MapGet: " + JSON.stringify(recs1));

  // Iteration 1 untainted key, iteration 2 tainted colliding key.
  let collided;
  const recs2 = capturePropertyRecords(() => {
    collided = Map.groupBy([1, 2], x => (x === 1 ? "same" : attacker("same")));
  });
  assertEq(isInputObject(collided), true);
  assertEq(recs2.length, 0, JSON.stringify(recs2));
}

function testSetMethodsPropagationAndSuppression() {
  const mSmall = new Set([attacker("a")]);
  const mLarge = new Set([attacker("a"), "b", "c"]);
  const cleanSmall = new Set(["a"]);
  const cleanLarge = new Set(["a", "b", "c"]);
  const emptyMarked = new Set([attacker("gone")]);
  emptyMarked.clear();

  const records = capturePropertyRecords(() => {
    assertEq(isInputObject(mSmall.union(cleanLarge)), true);
    assertEq(isInputObject(cleanSmall.union(emptyMarked)), true);

    // Intersection covers both this.size <= other.size and this.size > other.size.
    assertEq(isInputObject(mSmall.intersection(cleanLarge)), true);
    assertEq(isInputObject(mLarge.intersection(cleanSmall)), true);
    assertEq(isInputObject(cleanSmall.intersection(mLarge)), true);
    assertEq(isInputObject(cleanLarge.intersection(emptyMarked)), true);

    // Difference covers both size branches.
    assertEq(isInputObject(mSmall.difference(mLarge)), true);
    assertEq(isInputObject(mLarge.difference(mSmall)), true);
    assertEq(isInputObject(cleanSmall.difference(mLarge)), false);

    // Symmetric difference propagates from both sides.
    assertEq(isInputObject(mSmall.symmetricDifference(cleanLarge)), true);
    assertEq(isInputObject(cleanSmall.symmetricDifference(emptyMarked)), true);

    // Map used as ES2025 SetRecord argument.
    const markedMap = new Map([[attacker("a"), 1]]);
    assertEq(isInputObject(cleanSmall.intersection(markedMap)), true);

    // Predicate set methods suppress internal has lookups.
    assertEq(mSmall.isSubsetOf(mLarge), true);
    assertEq(mLarge.isSupersetOf(mSmall), true);
    assertEq(mSmall.isDisjointFrom(mLarge), false);
    assertEq(mLarge.isDisjointFrom(mSmall), false);
  });
  const collectionRecords =
      records.filter(r => r.source === "Map" || r.source === "Set");
  assertEq(collectionRecords.length, 0,
           "Set methods emitted spurious collection records: " +
               JSON.stringify(collectionRecords));
  // Self-hosted Set.js for-of loops still emit transient {value, done} plain-object
  // reads from the deferred Wave 3a S3 iterator-result follow-up; reject all else.
  const unexpectedRecords = records.filter(
      r => !(r.source === "object" && (r.key === "done" || r.key === "value")));
  assertEq(unexpectedRecords.length, 0,
           "Set methods emitted unexpected non-iterator-result records: " +
               JSON.stringify(unexpectedRecords));

  // User-defined set-like has() callback MUST still record its own reads.
  const watched = new Set([attacker("secret")]);
  const customSetLike = {
    size: 5,
    has(v) {
      return watched.has(v);
    },
    keys() {
      return ["a"].values();
    },
  };
  const callbackRecords = capturePropertyRecords(() => {
    cleanSmall.intersection(customSetLike);
  });
  assertEq(callbackRecords.length, 1, JSON.stringify(callbackRecords));
  assertEq(callbackRecords[0].key, "a");
}

function testIteratorsUniversalStubLiveAndExhausted() {
  // Warm universal MapIteratorNext / SetIteratorNext / forEach stubs on unmarked instances.
  const cleanMap = new Map([["u1", 1], ["u2", 2]]);
  const cleanSet = new Set(["u1", "u2"]);
  for (let i = 0; i < 3000; i++) {
    for (const k of cleanMap.keys()) {
      assertNotTainted(k);
    }
    for (const [k] of cleanMap.entries()) {
      assertNotTainted(k);
    }
    cleanMap.forEach((v, k) => { assertNotTainted(k); });
    for (const v of cleanSet.values()) {
      assertNotTainted(v);
    }
    cleanSet.forEach(v => { assertNotTainted(v); });
  }

  // Marked Map and Set must bypass universal stub and clone the keys of an input.
  const markedMap = new Map([
    [attacker("mx", "location.search"), "cleanVal"],
    ["", "emptyKeyVal"],
    ["other", attacker("taintedVal", "location.hash")],
  ]);
  for (const k of markedMap.keys()) {
    if (k !== "mx") {
      assertNotTainted(k);
    } else {
      assertTainted(k);
      assertEq(hasSource(k, "location.search"), true);
    }
  }
  for (const [k] of markedMap.entries()) {
    assertEq(k.taint.length > 0, k === "mx");
  }
  const forEachKeys = [];
  markedMap.forEach((v, k) => {
    forEachKeys.push(k);
    assertEq(k.taint.length > 0, k === "mx");
  });
  assertEq(forEachKeys.length, 3);

  // Map.prototype.values() skips slot 0 and keeps clean values untainted.
  const vals = [...markedMap.values()];
  assertNotTainted(vals[0]);
  assertNotTainted(vals[1]);
  assertTainted(vals[2]);

  const markedSet = new Set([attacker("sx", "location.hash"), ""]);
  for (const v of markedSet.values()) {
    if (v === "") {
      assertNotTainted(v);
    } else {
      assertTainted(v);
      assertEq(hasSource(v, "location.hash"), true);
    }
  }
  markedSet.forEach(v => {
    if (v !== "") {
      assertTainted(v);
    }
  });

  // HashableValue atom isolation check.
  assertNotTainted("mx");
  assertNotTainted("other");
  assertNotTainted("sx");
  assertNotTainted("");

  // RS1: Live iterator created BEFORE target becomes marked.
  const liveMap = new Map([["first", 1], ["second", 2]]);
  const mapIter = liveMap.keys();
  const step1 = mapIter.next();
  assertEq(step1.value, "first");
  assertNotTainted(step1.value);
  liveMap.set(attacker("third", "location.search"), 3);
  const step2 = mapIter.next();
  assertEq(step2.value, "second");
  assertNotTainted(step2.value);
  const step3 = mapIter.next();
  assertEq(step3.value, "third");
  assertTainted(step3.value);
  // Exhausted iterator (!isActive()) must stay safe across repeated calls.
  for (let i = 0; i < 200; i++) {
    const done = mapIter.next();
    assertEq(done.done, true);
    assertEq(done.value, undefined);
  }

  const liveSet = new Set(["first", "second"]);
  const setIter = liveSet.values();
  assertNotTainted(setIter.next().value);
  liveSet.add(attacker("third", "location.search"));
  const s2 = setIter.next();
  assertEq(s2.value, "second");
  assertNotTainted(s2.value);
  const s3 = setIter.next();
  assertEq(s3.value, "third");
  assertTainted(s3.value);
  for (let i = 0; i < 200; i++) {
    const done = setIter.next();
    assertEq(done.done, true);
  }

  // Freshly exhausted unmarked iterator (RS1 attach-time !isActive() check).
  const emptyIter = new Map().keys();
  for (let i = 0; i < 200; i++) {
    assertEq(emptyIter.next().done, true);
  }
}

function testPolymorphicJitGuards() {
  class SubMap extends Map {}
  class SubSet extends Set {}

  const m1 = new Map([["k", 1], [1, 2]]);
  const m2 = new Map([["k", 1]]);
  m2.expando = true;
  const m3 = new SubMap([["k", 1]]);

  const s1 = new Set(["k", 1]);
  const s2 = new Set(["k"]);
  s2.expando = true;
  const s3 = new SubSet(["k"]);

  function doGet(m, k) { return m.get(k); }
  function doMapHas(m, k) { return m.has(k); }
  function doSetHas(s, k) { return s.has(k); }

  // Widen emitOptimisticClassGuard from guardShapeForClass to guardClass.
  for (let i = 0; i < 3000; i++) {
    const m = i % 3 === 0 ? m1 : i % 3 === 1 ? m2 : m3;
    const k = i % 2 === 0 ? "k" : 1;
    doGet(m, k);
    doMapHas(m, k);
    const s = i % 3 === 0 ? s1 : i % 3 === 1 ? s2 : s3;
    doSetHas(s, k);
  }

  const markedMap = new Map([[attacker("mx"), "hit"]]);
  const markedSet = new Set([attacker("sx")]);

  const recs = capturePropertyRecords(() => {
    for (let i = 0; i < 3000; i++) {
      assertEq(doGet(markedMap, "mx"), "hit");
      assertEq(doGet(markedMap, "miss"), undefined);
      assertEq(doMapHas(markedMap, "mx"), true);
      assertEq(doMapHas(markedMap, "miss"), false);
      assertEq(doSetHas(markedSet, "sx"), true);
      assertEq(doSetHas(markedSet, "miss"), false);
    }
  });
  assertEq(recs.filter(r => r.operation === "MapGet" && r.key === "mx").length, 3000);
  assertEq(recs.filter(r => r.operation === "MapGet" && r.key === "miss").length, 3000);
  assertEq(recs.filter(r => r.operation === "MapHas" && r.key === "mx").length, 3000);
  assertEq(recs.filter(r => r.operation === "MapHas" && r.key === "miss").length, 3000);
  assertEq(recs.filter(r => r.operation === "SetHas" && r.key === "sx").length, 3000);
  assertEq(recs.filter(r => r.operation === "SetHas" && r.key === "miss").length, 3000);

  // Monomorphic unmarked -> marked shape transition via inlined Map.set / Set.add.
  function putMap(m, k, v) { m.set(k, v); }
  function putSet(s, k) { s.add(k); }
  const monoM = new Map([["a", 1]]);
  const monoS = new Set(["a"]);
  function monoGet(m, k) { return m.get(k); }
  function monoSetHas(s, k) { return s.has(k); }
  for (let i = 0; i < 3000; i++) {
    putMap(monoM, "a", 1);
    putSet(monoS, "a");
    monoGet(monoM, "a");
    monoSetHas(monoS, "a");
  }
  assertEq(isInputObject(monoM), false);
  assertEq(isInputObject(monoS), false);
  putMap(monoM, attacker("t"), 2);
  putSet(monoS, attacker("t"));
  assertEq(isInputObject(monoM), true);
  assertEq(isInputObject(monoS), true);
  const transRecs = capturePropertyRecords(() => {
    monoGet(monoM, "probe");
    monoSetHas(monoS, "probe");
  });
  assertEq(transRecs.some(r => r.source === "Map" && r.key === "probe"), true);
  assertEq(transRecs.some(r => r.source === "Set" && r.key === "probe"), true);
}

function runGcSlice() {
  for (let i = 0; i < 8; i++) {
    const parsed = JSON.parse(attacker('{"mz":1,"extra":2}'));
    const m = new Map(Object.entries(parsed));
    assertEq(isInputObject(m), true);
    m.getOrInsert(attacker("ins"), 3);
    for (const k of m.keys()) {
      assertTainted(k);
    }
    const s = new Set(Object.keys(parsed));
    assertEq(isInputObject(s), true);
    const u = s.union(new Set(["z"]));
    assertEq(isInputObject(u), true);
    for (const v of u.values()) {
      assertEq(v.taint.length > 0, v !== "z");
    }
  }
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    testMarkingAndPropagation();
    testLookupRecordingAndKeyTypes();
    testMapGroupBySuppressionAndCollision();
    testSetMethodsPropagationAndSuppression();
    testIteratorsUniversalStubLiveAndExhausted();
    testPolymorphicJitGuards();
    runGcSlice();
    if (typeof gczeal === "function") {
      for (const mode of [2, 10, 14, 19]) {
        gczeal(mode, 1);
        try {
          runGcSlice();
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
