// |reftest| skip-if(!xulRuntime.shell) -- needs setInputObjectsEnabled
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A zone marks 4,096 objects that only hold an input as a value or whose names
// come out of the storage. Behind them it has room for 16,384 objects with a key
// that an attacker can have chosen, or with a value that a server wrote back.
// What it leaves out is counted. The results of iterators take none of this room.

const VALUES = 4096;
const ALL = VALUES + 16384;

const input = text => String.tainted(text, "location.search");

const arrayOf = (length, make) => Array.from({length}, make);
const holder = () => ({text: input("x")});
const parsed = () => {
  const object = {};
  object[input("name")] = "x";
  return object;
};

// Runs a test in a zone without marked objects.
function withEmptyZone(run) {
  gc();
  takeDroppedZoneMarkCount();
  run();
}

// One object can count more than once, since each store tries to mark it.
function assertMarked(objects, count, what) {
  assertEq(objects.filter(isInputObject).length, count, `${what}: marked`);
  assertEq(takeDroppedZoneMarkCount() > 0, count < objects.length, `${what}: counted`);
}

function valuesTest() {
  withEmptyZone(() => {
    const held = arrayOf(VALUES, holder);
    assertMarked(held, VALUES, "at the limit");
    assertMarked([holder()], 0, "above it");
    assertEq(held.length, VALUES);
  });
}

// Every way to get a key of an attacker, and every copy of such an object.
function keysAtAFullTableTest() {
  let source;
  const ways = {
    "a tainted key": parsed,
    "a literal": () => ({[input("name")]: 1}),
    "fromEntries": () => Object.fromEntries([[input("name"), 1]]),
    "JSON": () => JSON.parse(input('{"a":1}')),
    "a Map": () => new Map([[input("name"), 1]]),
    "a Set": () => new Set([input("name")]),
    "assign": () => Object.assign({}, source),
    "spread": () => ({...source}),
    "rest": () => { const {other, ...rest} = source; return rest; },
    "a clone": () => deserialize(serialize(source)),
    "a copy of a Map": () => new Map(new Map([[input("name"), 1]])),
  };
  withEmptyZone(() => {
    source = parsed();
    const held = arrayOf(VALUES - 1, holder);
    assertMarked(held, VALUES - 1, "full of values");
    for (const [what, make] of Object.entries(ways)) {
      const object = make();
      assertEq(isInputObject(object), true, `${what}: marked`);
      assertEq(takeDroppedZoneMarkCount(), 0, `${what}: none left out`);
      const [key] = object instanceof Set || object instanceof Map ?
        object.keys() : Object.keys(object);
      assertEq(key.taint.length > 0, true, `${what}: the key has the taint`);
    }
    const written = JSON.parse(`{"q":"${String.tainted("x", "server.reflection")}"}`);
    assertMarked([written], 1, "a value that a server wrote back");
    assertMarked([Object.assign({}, held[0])], 0, "a copy without such a key");
    assertEq(isInputObject(source), true);
  });
  source = null;
}

function keysTest() {
  withEmptyZone(() => {
    const held = arrayOf(VALUES, holder).concat(arrayOf(ALL - VALUES, parsed));
    assertMarked(held, ALL, "at the limit of both");
    assertMarked([parsed()], 0, "above it");
    assertEq(held.length, ALL);
  });
}

// The rows of a cache, whose names come out of a stored text, never keep the
// names of a query out.
function storedRowsTest() {
  const cache = JSON.stringify(arrayOf(ALL + 100, (_, id) => ({id})));
  for (const source of ["localStorage.getItem", "document.cookie"]) {
    withEmptyZone(() => {
      const rows = JSON.parse(String.tainted(cache, source));
      assertMarked(rows, VALUES, `rows from ${source}`);
      const query = Object.fromEntries([[input("mode"), "x"]]);
      assertMarked([query], 1, "a query behind them");
      assertEq(Object.keys(query)[0].taint.length > 0, true, "its name has the taint");
      setInputRecording(true);
      query.redirect;
      const asked = drainInputRecords().map(({kind, key}) => `${kind} ${key}`);
      setInputRecording(false);
      assertEq(asked.join(), "property redirect", "and what code asks it for is told");
      assertEq(rows.length, ALL + 100);
    });
  }
}

// Objects that a page drops at once give their room back at the next collection,
// also at a small one. input-objects-mark-room.js has those that it drops later.
function droppedObjectsTest() {
  withEmptyZone(() => {
    let marked = 0;
    for (let i = 0; i < 3 * VALUES; i++) {
      marked += isInputObject(holder()) ? 1 : 0;
    }
    assertEq(marked >= VALUES, true, "they take the room");
    minorgc();
    assertEq(isInputObject(holder()), true, "and give it back");
  });
}

// The result of an iterator gets no mark by its value, and any other object does.
function iteratorsTest() {
  withEmptyZone(() => {
    const text = input("ab");
    function* generate() {
      yield text;
    }
    const iterators = {
      String: text[Symbol.iterator](),
      Array: [text][Symbol.iterator](),
      Map: new Map([[1, text]]).values(),
      Set: new Set([text]).values(),
      matchAll: text.matchAll(/a/g),
      generator: generate(),
    };
    for (const [name, iterator] of Object.entries(iterators)) {
      const result = iterator.next();
      assertEq(result.done, false, name);
      assertEq(isInputObject(result), false, `the result of ${name}`);
    }
    assertEq(iterators.String.next().value.taint.length, 1, "its value has the taint");

    assertEq(isInputObject({value: text}), true, "an object without done");
    assertEq(isInputObject({value: text, name: 1}), true, "with another name");
    assertEq(isInputObject({value: text, done: false, name: 1}), true, "with a third name");
    const many = {a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: 8, value: text, done: 1};
    assertEq(isInputObject(many), true, "with many more");
    const key = {value: 1, done: 1};
    key[input("done")] = 2;
    assertEq(isInputObject(key), true, "with a key of an attacker");
  });
}

// A loop over a text makes a result for each character.
function longLoopTest() {
  withEmptyZone(() => {
    let length = 0;
    const kept = [];
    const long = input("a".repeat(VALUES + 10));
    for (const c of long) {
      length += c.length;
    }
    for (const iterator = long[Symbol.iterator]();;) {
      const result = iterator.next();
      kept.push(result);
      if (result.done) break;
    }
    assertEq(length, VALUES + 10);
    assertEq(kept.some(isInputObject), false);
    assertEq(takeDroppedZoneMarkCount(), 0, "a long loop leaves room");
  });
}

setInputObjectsEnabled(true);
try {
  valuesTest();
  keysAtAFullTableTest();
  keysTest();
  storedRowsTest();
  droppedObjectsTest();
  iteratorsTest();
  longLoopTest();
} finally {
  setInputObjectsEnabled(false);
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
