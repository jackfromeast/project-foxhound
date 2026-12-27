// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A page sees the same whether records are made or not: random programs look
// tainted and other names up in all kinds of tables, and give the same values,
// exceptions and order of their own code. Run this under every tier
// configuration: jstests.py --jitflags=all non262/taint

const PROGRAMS = 40;
const LOOKUPS = 250;

const NAMES = ["a", "b", "home", "cart", "length", "name", "size", "toString",
               "none", "0", "1", "7", "4294967295", "-1", "\u6f22", "get",
               "long".repeat(9)];
const SOURCES = ["location.search", "MessageEvent", "localStorage.getItem",
                 "fetch.text()"];

let state;
function below(n) {
  state = (Math.imul(state, 1103515245) + 12345) >>> 0;
  return (state >>> 8) % n;
}
const pick = list => list[below(list.length)];

// What the program could observe, in its order.
let seen;
const note = text => seen.push(text);

function key() {
  const name = pick(NAMES);
  switch (below(9)) {
    case 0: return name;
    case 1: return (name + "_").slice(0, -1);
    case 2: return name.slice(0, -1) + String.tainted(name.at(-1), pick(SOURCES));
    case 3: return pick([0, 2.5, NaN, null, undefined, true, Symbol.iterator]);
    case 4: return {toString() { note("toString"); return name; }};
    default: return String.tainted(name, pick(SOURCES));
  }
}

function fill(table) {
  for (let i = below(6); i > 0; i--) {
    try {
      table[pick([key(), pick(NAMES)])] =
        pick([1, undefined, String.tainted("text", "location.hash")]);
    } catch (e) {
      note(e.name);
    }
  }
  return table;
}

const logged = trap => (target, name, receiver) => {
  note(`${trap} ${String(name)}`);
  return Reflect[trap](target, name, receiver);
};

class Page {
  home() {}
  get cart() { note("get cart"); return 5; }
}

const TABLES = [
  () => fill({}),
  () => fill(Object.create(null)),
  () => fill(Object.create(table())),
  () => fill(new Page()),
  () => { const t = fill({a: 1, b: 2, home: 3}); delete t.b; return fill(t); },
  () => fill(Object.defineProperty({}, "home", {
    get() { note("throw"); throw new RangeError("home"); }, configurable: true,
  })),
  () => new Proxy(table(), {get: logged("get"), has: logged("has")}),
  () => new Proxy(table(), {}),
  () => fill([1, , 3]),
  () => new Uint8Array(3),
  () => new Map([["home", 1], ["0", 2], [key(), 3], [7, key()]]),
  () => new Set(["cart", "1", key(), 0]),
  () => fill(function page(x) {}),
  () => Object.freeze(fill({cart: 2})),
  () => fill(Object.fromEntries(Array.from({length: 80}, (_, i) => ["p" + i, i]))),
];
function table() {
  return pick(TABLES)();
}

const FORMS = [
  "t[k]",
  "k in t",
  "Object.hasOwn(t, k)",
  "Object.prototype.hasOwnProperty.call(t, k)",
  "(({[k]: v}) => v)(t)",
  "t.get ? t.get(k) : t[k]",
  "t.has ? t.has(k) : t?.[k]",
  "[t[k], t[k === 'none' ? 'a' : 'b']]",
  "Object.keys(t).filter(name => name === 'home' || t[name] === k).length",
  "{ let names = ''; for (const name in t) names += name; return names; }",
];

function show(value) {
  return value !== null && /^(object|function)$/.test(typeof value)
    ? typeof value + (Array.isArray(value) ? value.map(show) : "")
    : String(value);
}

function run(seed, on) {
  setInputObjectsEnabled(on);
  setInputComparisonsEnabled(on);
  setInputLookupsEnabled(on);
  state = seed * 7919 + 1;
  seen = [];
  const tables = Array.from({length: 1 + below(5)}, table);
  const keys = Array.from({length: 1 + below(9)}, key);
  const sites = Array.from({length: 3}, () => {
    const form = pick(FORMS);
    return eval(`(t, k) => ${form.startsWith("{") ? form : `(${form})`}`);
  });
  setInputRecording(on);
  for (let i = 0; i < LOOKUPS; i++) {
    const t = tables[i % tables.length];
    try {
      note(show(sites[i % sites.length](t, keys[i * 5 % keys.length])));
      if (i % 97 === 50) {
        note(String(pick([true, false]) ? delete t[pick(NAMES)] : fill(t) === t));
      }
    } catch (e) {
      note(`${e.name} ${e.message}`);
    }
  }
  const records = drainInputRecords().length;
  setInputRecording(false);
  return {seen: seen.join("\n"), records};
}

try {
  let records = 0;
  for (let seed = 1; seed <= PROGRAMS; seed++) {
    const off = run(seed, false);
    const on = run(seed, true);
    assertEq(on.seen, off.seen, `program ${seed}`);
    records += on.records;
  }
  assertEq(records > PROGRAMS * 20, true, `the programs make ${records} records`);
} finally {
  setInputRecording(false);
  setInputObjectsEnabled(false);
  setInputComparisonsEnabled(false);
  setInputLookupsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
