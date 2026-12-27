/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A lookup of a string tainted by an attacker source in an object, a Map or a
// Set of the page is recorded as kind "lookup" in every tier, once per lookup,
// with the same fields and the same site in each tier. Run this under every
// tier configuration: jstests.py --jitflags=all non262/taint

const WARMUP = 3000;

function attacker(value) {
  return String.tainted(value, "location.search");
}

function siteOf(r) {
  return [r.filename, r.line, r.column, r.sourceId, r.sourceStart,
          r.pcOffset].join(":");
}

function lookupRecords(run) {
  setInputRecording(true);
  try {
    run();
    return drainInputRecords().filter(r => r.kind === "lookup");
  } finally {
    setInputRecording(false);
  }
}

function warm(fn, ...args) {
  return lookupRecords(() => {
    for (let i = 0; i < WARMUP; i++) {
      fn(...args);
    }
  });
}

// Every record has the expected fields and the same site, and there is one
// per call.
function assertEveryCall(records, expected, name) {
  assertEq(records.length, WARMUP,
           name + ": " + JSON.stringify(records.slice(0, 2)));
  const site = siteOf(records[0]);
  for (const r of records) {
    assertEq(r.source, expected.source ?? "object", name);
    assertEq(r.operation, expected.operation, name);
    assertEq(r.key, null, name);
    assertEq(r.present, expected.present, name);
    assertEq(r.value, expected.value, name);
    assertEq(r.table, expected.table ?? "Object", name);
    assertEq(r.names.join(), expected.names ?? "home,detail", name);
    assertEq(r.namesTotal, expected.total ?? 2, name);
    assertEq(r.taintSources.join(), "location.search", name);
    assertEq(siteOf(r), site, name + " site of tier " + r.tier);
  }
}

function assertSilent(records, name) {
  assertEq(records.length, 0, name + ": " + JSON.stringify(records.slice(0, 2)));
}

const views = () => ({home() { return 1; }, detail() { return 2; }});

function read(table, k) { return table[k]; }
function call(table, k) { return table[k]?.(); }
function isIn(table, k) { return k in table; }
function hasOwn(table, k) { return Object.hasOwn(table, k); }
function ownMethod(table, k) { return table.hasOwnProperty(k); }
function ownBorrowed(table, k) {
  return Object.prototype.hasOwnProperty.call(table, k);
}
function pick(table, k) {
  const {[k]: view} = table;
  return view;
}
function mapGet(map, k) { return map.get(k); }
function has(collection, k) { return collection.has(k); }

const FORMS = [
  [read, "GetElem"], [call, "GetElem"], [pick, "GetElem"], [isIn, "In"],
  [hasOwn, "HasOwn"], [ownMethod, "HasOwn"], [ownBorrowed, "HasOwn"],
];

function objectTest() {
  for (const [form, operation] of FORMS) {
    const table = views();
    assertEveryCall(warm(form, table, attacker("fxdecoy")),
                    {operation, present: false, value: "fxdecoy"},
                    form.name + " miss");
    assertEveryCall(warm(form, table, attacker("detail")),
                    {operation, present: true, value: "detail"},
                    form.name + " hit");
  }
}

function collectionTest() {
  const map = new Map([["home", 1], ["detail", undefined]]);
  assertEveryCall(warm(mapGet, map, attacker("fxdecoy")),
                  {source: "Map", operation: "MapGet", present: false,
                   value: "fxdecoy", table: "Map"}, "get miss");
  assertEveryCall(warm(mapGet, map, attacker("detail")),
                  {source: "Map", operation: "MapGet", present: true,
                   value: "detail", table: "Map"}, "get of undefined");
  assertEveryCall(warm(has, map, attacker("home")),
                  {source: "Map", operation: "MapHas", present: true,
                   value: "home", table: "Map"}, "Map has");
  assertEveryCall(warm(has, new Set(["home", "detail"]), attacker("fxdecoy")),
                  {source: "Set", operation: "SetHas", present: false,
                   value: "fxdecoy", table: "Set"}, "Set has");
}

// The own fields come first, then the methods of the classes.
function classTest() {
  class Panel {
    close() {}
    open() {}
  }
  class SidePanel extends Panel {
    constructor() { super(); this.width = 3; }
    open() {}
    run(k) { return this[k]?.(); }
  }
  function run(panel, k) { return panel.run(k); }
  assertEveryCall(warm(run, new SidePanel(), attacker("close")),
                  {operation: "GetElem", present: true, value: "close",
                   table: "SidePanel", names: "width,constructor,open,run,close",
                   total: 5}, "method of a class");
}

// Untainted keys warm the caches first, in each state that they can have. A
// tainted key of the same text is still recorded.
function warmedTest() {
  const shapes = Array.from({length: 40}, (_, i) =>
    ({...views(), ["own" + i]() { return i; }}));
  const keys = ["home", "detail", "toString", "none",
                ...shapes.map((_, i) => "own" + i)];
  for (const [form, operation] of FORMS) {
    const table = views();
    for (const text of ["home", "none"]) {
      const site = eval("(" + form + ")");
      assertSilent(warm(site, table, text), form.name + " untainted");
      const records = lookupRecords(() => {
        for (let i = 0; i < WARMUP; i++) {
          site(table, i % 10 === 9 ? attacker(text) : text);
        }
      });
      assertEq(records.length, WARMUP / 10, form.name + " of " + text);
      assertEq(records.every(r => r.operation === operation &&
                                  r.value === text &&
                                  r.present === (text === "home")), true);
    }
    const site = eval("(" + form + ")");
    assertSilent(lookupRecords(() => {
      for (let i = 0; i < WARMUP; i++) {
        site(shapes[i % shapes.length], keys[i % keys.length]);
      }
    }), form.name + " untainted, many shapes");
    const records = lookupRecords(() => {
      for (let i = 0; i < WARMUP; i++) {
        const key = keys[i % keys.length];
        site(shapes[i % shapes.length], i % 10 === 9 ? attacker(key) : key);
      }
    });
    assertEq(records.length, WARMUP / 10, form.name + ", many shapes");
    assertEq(records.every(r => r.namesTotal === 3), true, form.name);
  }
  for (const [form, collection] of [[mapGet, new Map([["home", 1]])],
                                    [has, new Map([["home", 1]])],
                                    [has, new Set(["home"])]]) {
    for (const others of [["home"], ["home", 1, {}, null, "none"]]) {
      const site = eval("(" + form + ")");
      const records = lookupRecords(() => {
        for (let i = 0; i < 2 * WARMUP; i++) {
          site(collection, i < WARMUP || i % 10 !== 9 ?
            others[i % others.length] : attacker("home"));
        }
      });
      assertEq(records.length, WARMUP / 10, form.name + ", warmed");
      assertEq(records.every(r => r.present && r.value === "home"), true);
    }
  }
}

function silentTest() {
  const table = views();
  const decoy = attacker("fxdecoy");
  assertSilent(warm(read, table, "fxdecoy"), "untainted");
  assertSilent(warm(read, {...table, 5: 1}, attacker("5")), "an index");
  assertSilent(warm(read, table, String.tainted("fxdecoy")), "manual source");
  assertSilent(warm(read, table,
                    String.tainted("fxdecoy", "localStorage.getItem")),
               "storage");
  assertSilent(warm(read, table, String.tainted("fxdecoy", "document.cookie")),
               "cookie");
  assertSilent(warm(read, ["home"], decoy), "an array");
  assertSilent(warm(read, new Uint8Array(3), decoy), "a typed array");
  assertSilent(warm(read, "home", decoy), "a string");
  assertSilent(warm(read, new String("home"), decoy), "a String object");
  assertSilent(warm(read, 7, decoy), "a number");
  assertSilent(warm(function () { return arguments[decoy]; }, 1), "arguments");
  assertSilent(warm(read, {}, decoy), "an object without a name");
  assertSilent(warm(read, Object.create(null), decoy), "no name, no prototype");
  assertSilent(warm(read, () => {}, decoy), "a function");
  assertSilent(warm(read, {[Symbol("s")]: 1}, decoy), "a symbol alone");
  assertSilent(warm(mapGet, new Map(), decoy), "an empty Map");
  assertSilent(warm(mapGet, new Map([[1, 2], [null, 3]]), decoy),
               "a Map without a text");
  assertSilent(warm(has, new Set([{}]), decoy), "a Set without a text");
}

// The names of an object that only holds an input as a value are those of the
// page. An object whose names are an attacker's makes property records alone.
function inputObjectTest() {
  setInputObjectsEnabled(true);
  try {
    const decoy = attacker("fxdecoy");
    const inputs = {
      "names of an input": {...views(), [attacker("up")]: 1},
      "a prototype with such names": {__proto__: {[attacker("up")]: 1}, home: 1},
      "a proxy of such names": new Proxy({[attacker("up")]: 1}, {}),
    };
    for (const [name, table] of Object.entries(inputs)) {
      assertSilent(warm(read, table, decoy), name);
    }
    assertSilent(warm(mapGet, new Map([[attacker("up"), 1]]), decoy),
                 "a Map with a name of an input");
    assertSilent(warm(has, new Set([attacker("up")]), decoy),
                 "a Set with one");
    const mapOf = value => new Map([["home", value], ["detail", 1]]);
    for (const form of [read, isIn, hasOwn]) {
      const operation = FORMS.find(([other]) => other === form)[1];
      assertEveryCall(warm(form, {home: attacker("up"), detail: 1}, decoy),
                      {operation, present: false, value: "fxdecoy"},
                      form.name + " of an object that holds an input");
      assertEveryCall(warm(form, views(), decoy),
                      {operation, present: false, value: "fxdecoy"},
                      form.name + " of a table beside them");
    }
    assertEveryCall(warm(mapGet, mapOf(attacker("up")), attacker("home")),
                    {source: "Map", operation: "MapGet", present: true,
                     value: "home", table: "Map"}, "a Map that holds an input");
    assertEveryCall(warm(has, mapOf(attacker("up")), decoy),
                    {source: "Map", operation: "MapHas", present: false,
                     value: "fxdecoy", table: "Map"}, "has of such a Map");
  } finally {
    setInputObjectsEnabled(false);
  }
}

function sourceTest() {
  const origin = String.tainted("https://a.example", "MessageEvent.origin");
  const [r] = lookupRecords(() => has(new Set(["https://b.example"]), origin));
  assertEq(r.taintSources.join(), "MessageEvent.origin");
  assertEq(r.names.join(), "https://b.example");
  setInputCompareCookies(true);
  try {
    const cookie = String.tainted("fxdecoy", "document.cookie");
    const [c] = lookupRecords(() => read(views(), cookie));
    assertEq(c.taintSources.join(), "document.cookie");
  } finally {
    setInputCompareCookies(false);
  }
}

function prefTest() {
  setInputLookupsEnabled(false);
  try {
    assertSilent(warm(read, views(), attacker("home")), "pref off");
  } finally {
    setInputLookupsEnabled(true);
  }
  assertEveryCall(warm(read, views(), attacker("home")),
                  {operation: "GetElem", present: true, value: "home"},
                  "pref on again");
}

if (typeof setInputLookupsEnabled === "function") {
  setInputLookupsEnabled(true);
  try {
    objectTest();
    collectionTest();
    classTest();
    warmedTest();
    silentTest();
    inputObjectTest();
    sourceTest();
    prefTest();
  } finally {
    setInputRecording(false);
    setInputLookupsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
