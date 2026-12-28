// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A tainted key that comes late into a hot loop is recorded, however compiled
// code joined the guards of the keys or moved them out of the loop. Run this
// under every tier configuration: jstests.py --jitflags=all non262/taint

const ROUNDS = 4000;
const LATE = 3000;
const TAINTED = String.tainted("home", "location.search");

const COLLECTIONS = {
  table: {home: 1, cart: 2},
  other: {home: 3},
  map: new Map([["home", 1], ["cart", 2]]),
  set: new Set(["home"]),
};

// What the loop does with the key |k|, and how many records a tainted one makes.
const LOOKUPS = [
  ["s += table[k];"],
  ["if (k in table) s++;"],
  ["if (Object.hasOwn(table, k)) s++;"],
  ["s += map.get(k);"],
  ["if (map.has(k)) s++;"],
  ["if (set.has(k)) s++;"],
  ["s += table[k] + other[k];", 2],
  ["s += table[k] + map.get('home'); if ('cart' in table) s++;"],
  ["if (k === 'cart') s++; s += table[k];"],
];

// How the key gets there: the code before the loop, the code in it, and in how
// many rounds the key is tainted.
const WAYS = {
  "an element": [
    "const keys = Array(ROUNDS).fill('home'); if (last) keys[LATE] = TAINTED;",
    "const k = keys[i];", 1],
  "a slot that the loop stores": [
    "const o = {k: 'home'};",
    "o.k = last && i === LATE ? TAINTED : 'home'; const k = o.k;", 1],
  "a slot that a call stores": [
    "const o = {k: 'home'}; const put = i => { o.k = last && i === LATE ? TAINTED : 'home'; };",
    "put(i); const k = o.k;", 1],
  "a slot that nothing stores": [
    "const o = {k: last ? TAINTED : 'home'};", "const k = o.k;", ROUNDS],
  "a variable": [
    "let k = 'home';", "k = last && i === LATE ? TAINTED : 'home';", 1],
  "an argument": ["", "const k = last ? TAINTED : arg;", ROUNDS],
  "one branch": [
    "const keys = ['home', TAINTED];",
    "const k = keys[last && i === LATE ? 1 : 0]; if (i % 2 === 0)", 1],
};

function countLookups(run) {
  setInputRecording(true);
  try {
    run();
    return drainInputRecords().filter(r => r.kind === "lookup").length;
  } finally {
    setInputRecording(false);
  }
}

setInputLookupsEnabled(true);
setInputComparisonsEnabled(true);
try {
  for (const [way, [before, inside, rounds]] of Object.entries(WAYS)) {
    for (const [lookup, records = 1] of LOOKUPS) {
      const loop = new Function("{table, other, map, set}", "last", "arg", `
        let s = 0;
        ${before}
        for (let i = 0; i < ROUNDS; i++) {
          ${inside} { ${lookup} }
        }
        return s;`);
      const run = last => countLookups(() => loop(COLLECTIONS, last, "home"));
      for (let i = 0; i < 3; i++) {
        assertEq(run(false), 0, `${lookup} by ${way}, no taint`);
      }
      assertEq(run(true), rounds * records, `${lookup} by ${way}`);
    }
  }
} finally {
  setInputLookupsEnabled(false);
  setInputComparisonsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
