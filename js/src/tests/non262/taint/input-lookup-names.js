// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The names of a lookup record are the own string keys of the table in their
// order, then those of the page's prototypes. Reading them runs no code of the
// page.

const decoy = String.tainted("fxdecoy", "location.search");

function lookup(table, run = t => t[decoy]) {
  setInputRecording(true);
  try {
    run(table);
    const records = drainInputRecords().filter(r => r.kind === "lookup");
    assertEq(records.length < 2, true, "one record at most");
    return records[0];
  } finally {
    setInputRecording(false);
  }
}

function assertNames(table, names, {total = names.length, name = "Object",
                                    run} = {}) {
  const r = lookup(table, run);
  assertEq(JSON.stringify(r.names), JSON.stringify(names));
  assertEq(r.namesTotal, total, r.names.join());
  assertEq(r.table, name);
}

function orderOfNames() {
  assertNames({b: 1, a: 2}, ["b", "a"]);
  assertNames({b: 1, 7: 1, a: 2, 3: 1}, ["3", "7", "b", "a"]);
  assertNames({b: 1, 70000: 1, 9: 1, 500000: 1}, ["9", "70000", "500000", "b"]);
  assertNames({b: 1, [Symbol("s")]: 2, a: 3}, ["b", "a"]);
  assertNames({"\u6f22": 1, "a b": 1, "": 1}, ["\u6f22", "a b", ""]);
  const holes = {0: 1, 1: 1, 2: 1, z: 1};
  delete holes[1];
  assertNames(holes, ["0", "2", "z"]);
  // A deleted name makes a dictionary of the object.
  const table = {a: 1, b: 2, c: 3, d: 4};
  delete table.b;
  table.b = 5;
  assertNames(table, ["a", "c", "d", "b"]);
  assertNames(Object.defineProperty({a: 1}, "hidden", {value: 1}),
              ["a", "hidden"]);
}

function manyNames() {
  const all = Array.from({length: 200}, (_, i) => "name" + i);
  const table = Object.fromEntries(all.map(name => [name, 1]));
  assertNames(table, all.slice(0, 64), {total: 200});
  assertNames(new Map(all.map(name => [name, 1])), all.slice(0, 64),
              {total: 200, name: "Map", run: map => map.get(decoy)});
  assertNames(new Set(all), all.slice(0, 64),
              {total: 200, name: "Set", run: set => set.has(decoy)});
  const list = Object.assign(Object.create(null), Array(100).fill(1));
  assertNames(list, all.slice(0, 64).map(name => name.slice(4)), {total: 100});
}

function prototypes() {
  function Router() { this.base = "/"; }
  Router.prototype.open = () => {};
  Router.prototype.base = "";
  assertNames(new Router(), ["base", "constructor", "open"], {name: "Router"});
  Router.prototype = {open() {}};
  assertNames(new Router(), ["base", "open"]);
  assertNames(Object.create({a: 1}, {b: {value: 1}}), ["b", "a"]);
  assertNames(Object.assign(Object.create(null), {a: 1}), ["a"]);
  // Names of the engine's own classes are none of the page.
  class Failure extends Error {
    retry() {}
  }
  const failure = new Failure();
  assertEq(lookup(failure).names.includes("retry"), true);
  assertEq(lookup(failure).names.includes("toString"), false);
  const parents = Array.from({length: 40}, (_, i) => ({["p" + i]: 1, q: 1}));
  parents.reduce((parent, one) => Object.setPrototypeOf(one, parent));
  const names = ["p39", "q", ...Array.from({length: 39}, (_, i) =>
    "p" + (38 - i))];
  assertNames(parents.at(-1), names);
}

function functions() {
  class Page {
    static home() {}
    static detail() {}
  }
  assertNames(Page, ["home", "detail"], {name: "Function"});
  assertNames(class extends Page { static more() {} },
              ["more", "home", "detail"], {name: "Function"});
  const jQuery = Object.assign(() => {}, {ajax: 1});
  assertNames(jQuery, ["ajax"], {name: "Function"});
  const heir = Object.setPrototypeOf(() => {}, {length: 1, open: 1});
  assertNames(heir, ["open"], {name: "Object"});
}

function collections() {
  assertNames(new Map([["b", 1], [5, 1], [null, 1], ["a", 1]]), ["b", "a"],
              {name: "Map", run: map => map.has(decoy)});
  class Routes extends Map {
    find(k) { return this.get(k); }
  }
  assertNames(new Routes([["home", 1]]), ["home"],
              {name: "Routes", run: routes => routes.find(decoy)});
  // The methods of a Map are looked up as those of any object.
  assertNames(new Routes([["home", 1]]), ["constructor", "find"],
              {name: "Routes"});
  const cleared = new Set(["a", "b", "c"]);
  cleared.delete("b");
  assertNames(cleared, ["a", "c"], {name: "Set", run: set => set.has(decoy)});
}

function noCodeOfThePage() {
  let calls = 0;
  const table = {
    get home() { calls++; return 1; },
    get constructor() { calls++; return 1; },
  };
  assertNames(table, ["home", "constructor"]);
  class Lazy {
    get home() { calls++; return 1; }
    static get name() { calls++; return "Other"; }
  }
  assertNames(new Lazy(), ["constructor", "home"], {name: "Lazy"});
  assertEq(calls, 0, "no getter ran");

  const traps = [];
  const watched = new Proxy({home: 1}, new Proxy({}, {
    get(_, trap) {
      traps.push(trap);
      return Reflect[trap];
    },
  }));
  const r = lookup(watched);
  assertEq(r.table, "Proxy");
  assertEq(r.names.join(), "home", "a proxy gives the names of its target");
  assertEq(r.namesTotal, 1);
  assertEq(r.present, false);
  assertEq(traps.join(), "get", "the traps of the lookup alone");
  const heir = lookup(Object.create(watched, {own: {value: 1}}));
  assertEq(heir.names.join(), "own");
  assertEq(traps.join(), "get,get");
}

function objectsOfTheDOM() {
  if (typeof FakeDOMObject !== "function") {
    return;
  }
  const node = new FakeDOMObject();
  const r = lookup(node);
  assertEq(r.table, "FakeDOMObject");
  assertEq(r.names.length + r.namesTotal, 0);
  assertEq(r.present, false);
  const x = String.tainted("x", "location.search");
  assertEq(lookup(node, n => n[x]).present, true);
  assertEq(lookup(node, n => x in n).present, true);
  assertEq(lookup(node, n => Object.hasOwn(n, x)).present, false);
  assertEq(lookup(globalThis).names.length, 0, "the global");
  // A custom element gives the methods of its class, and no field that code
  // puts on every node.
  class Panel {
    open() {}
    close() {}
  }
  Object.setPrototypeOf(Panel.prototype, FakeDOMObject.prototype);
  Object.setPrototypeOf(node, Panel.prototype);
  node.__fiber = 1;
  assertNames(node, ["constructor", "open", "close"], {name: "Panel"});
}

// Objects of one shape have the same names, until one of them changes.
function repeatedTables() {
  const read = (...tables) => {
    setInputRecording(true);
    tables.forEach(table => table[decoy]);
    const records = drainInputRecords().filter(r => r.kind === "lookup");
    setInputRecording(false);
    return records.map(r => r.names.join("")).join(" ");
  };
  const make = () => ({a: 1, b: 2});
  const table = make();
  assertEq(read(table, make(), table), "ab ab ab");
  table.c = 3;
  assertEq(read(table, make(), table), "abc ab abc");
  delete table.a;
  assertEq(read(table, table), "bc bc");
  const list = {0: 1, 1: 1, x: 1};
  assertEq(read(list, list), "01x 01x");
  list[2] = 1;
  assertEq(read(list), "012x");
  delete list[1];
  assertEq(read(list, list), "02x 02x");
  const parent = {p: 1}, child = Object.create(parent, {own: {value: 1}});
  assertEq(read(child, child), "ownp ownp");
  parent.q = 1;
  assertEq(read(child), "ownpq");
  Object.setPrototypeOf(child, null);
  assertEq(read(child, child), "own own");
  const map = new Map([["a", 1]]);
  const readMap = () => lookup(map, m => m.get(decoy)).names.join("");
  assertEq(readMap(), "a");
  map.delete("a");
  map.set("b", 1);
  assertEq(readMap(), "b");
}

function presence() {
  const table = {none: undefined, get broken() { return undefined; }};
  const at = name => lookup(table, t =>
    t[String.tainted(name, "location.search")]).present;
  assertEq(at("none"), true, "a name without a value");
  assertEq(at("broken"), true, "a getter without a value");
  assertEq(at("toString"), true, "a name of Object.prototype");
  assertEq(at("fxdecoy"), false);
}

setInputLookupsEnabled(true);
try {
  runTaintTest(orderOfNames);
  runTaintTest(manyNames);
  runTaintTest(prototypes);
  runTaintTest(functions);
  runTaintTest(collections);
  runTaintTest(noCodeOfThePage);
  runTaintTest(objectsOfTheDOM);
  runTaintTest(repeatedTables);
  runTaintTest(presence);
} finally {
  setInputLookupsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
