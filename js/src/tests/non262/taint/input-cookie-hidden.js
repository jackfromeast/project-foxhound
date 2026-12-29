// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// No record shows what came out of a cookie. A number of a cookie carries no
// taint, so its object remembers the cookie, and JSON.stringify marks it again.
// A key that came out of a cookie makes no property record.

const input = text => String.tainted(text, "location.search");
const cookie = text => String.tainted(text, "document.cookie");
const NUMBER = "73194628";

const isOfCookie = flow => flow.some(step => step.operation === "document.cookie");

function assertMarked(text, what) {
  for (const piece of [NUMBER, "true"]) {
    const at = text.indexOf(piece);
    assertEq(at >= 0, true, what);
    assertEq(text.taint.some(({begin, end, flow}) =>
      begin <= at && end >= at + piece.length && isOfCookie(flow)), true,
             `${what}: ${piece} in ${text}`);
  }
}

const again = object => JSON.parse(JSON.stringify(object));

function numbersInJSON() {
  const parsed = () => JSON.parse(`{"n":${cookie(NUMBER)},"on":true}`);
  const value = {...parsed(), q: input("x")};
  const name = Object.assign({[input("view")]: 1}, parsed());
  const later = parsed();
  later[input("view")] = 1;
  const list = JSON.parse(`{"q":"${input("x")}","list":[[${cookie(NUMBER)}],true]}`);
  for (const [what, object] of Object.entries({
    "a number alone": parsed(), "beside a value": value, "beside a name": name,
    "before a name": later, "in a list": list, "in a clone":
      deserialize(serialize(value)), "in a clone with a name":
      deserialize(serialize(name)),
  })) {
    assertMarked(JSON.stringify(object), what);
    assertMarked(JSON.stringify(again(again(object))), what + ", copied twice");
    assertMarked(JSON.stringify(object, null, 2), what + ", with an indent");
    assertMarked(JSON.stringify(object, (_, v) => v), what + ", replaced");
    assertMarked(JSON.stringify({deep: [{object}]}), what + ", inside of others");
  }
  // Something else in its place counts as of the cookie, which hides too much
  // and not too little.
  const overwritten = {c: cookie("text"), q: input("x")};
  overwritten.c = Number(NUMBER);
  overwritten.on = true;
  assertMarked(JSON.stringify(overwritten), "a number in place of the cookie");

  // The names of the page stay its own, and so do its numbers.
  for (const key of Object.keys(again(value))) {
    assertEq(key.taint.length, 0, key);
  }
  const page = JSON.stringify({n: 5, q: input("x"), on: true, more: [6]});
  assertEq(page.taint.map(({begin, end}) => page.slice(begin, end)).join(), "x");
  // A list has one range, which leaves out the texts and the names in it.
  const times = Array.from({length: 1000}, (_, i) => i);
  const long = {c: cookie("text"), times, more: [1, input("x"), [2, 3], {a: 4}, 5]};
  for (const indent of [0, 2]) {
    const text = JSON.stringify(long, null, indent);
    assertEq(text.taint.map(({begin, end}) => text.slice(begin, end)
      .replace(/\s/g, "")).join(" | "),
             `text | ${times} | 1 | x | 2,3 | 4 | 5`);
    assertEq(JSON.stringify(JSON.parse(text)), JSON.stringify(long));
  }

  const both = JSON.stringify([value, {n: 5}]);
  assertEq(both.taint.some(({end}) => end > both.lastIndexOf("{")), false,
           "an object behind that of the cookie");
}

const ROUNDS = 2000;

function countReads(read, holder, key) {
  setInputRecording(true);
  for (let i = 0; i < ROUNDS; i++) {
    read(holder, key);
  }
  const records = drainInputRecords().filter(r => r.kind === "property");
  setInputRecording(false);
  return records.length;
}

function keysOfACookie() {
  const object = () => ({q: input("x"), home: 1});
  const map = () => new Map([["q", input("x")], ["home", 1]]);
  const passOn = {get: (target, key) => Reflect.get(target, key),
                  has: (target, key) => key in target};
  for (const [code, holder] of [
    ["holder[key]", object()],
    ["key in holder", object()],
    ["Object.hasOwn(holder, key)", object()],
    ["holder.hasOwnProperty(key)", object()],
    ["(({[key]: value}) => value)(holder)", object()],
    ["Reflect.get(holder, key)", object()],
    ["holder[key]", {__proto__: object()}],
    ["holder[key]", new Proxy(object(), passOn)],
    ["holder.get(key)", map()],
    ["holder.has(key)", map()],
    ["holder.has(key)", new Set([input("x"), "home"])],
  ]) {
    const readOf = () => new Function("holder", "key", `return ${code};`);
    for (const text of ["home", "missing", "7"]) {
      const what = `${code} of ${text}`;
      assertEq(countReads(readOf(), holder, cookie(text)), 0, what);
      assertEq(countReads(readOf(), holder, input(text)), ROUNDS, what);
      // The same place, first with a name of the page.
      const read = readOf();
      assertEq(countReads(read, holder, text), ROUNDS, what);
      assertEq(countReads(read, holder, cookie(text)), 0, what);
      assertEq(countReads(read, holder, text), ROUNDS, what);
    }
  }
}

// Other names of the object are told, unless nothing says which is which.
function namesOfACookie() {
  for (const [make, told] of [
    [() => ({[cookie("sid")]: 1}), ""],
    [() => ({[cookie("sid")]: 1, [input("view")]: 2}), "view"],
    [() => ({[input("view")]: 2, [cookie("sid")]: 1}), "view"],
    [() => Object.assign({[input("view")]: 2}, {[cookie("sid")]: 1}), "view"],
    [() => again({[input("view")]: 2, [cookie("sid")]: 1}), "view"],
    [() => deserialize(serialize({[input("view")]: 2, [cookie("sid")]: 1})), "view"],
  ]) {
    const object = make();
    assertEq(isOfCookie(Object.keys(object).find(key => key === "sid").taint[0].flow),
             true, `${make}`);
    setInputRecording(true);
    for (let i = 0; i < ROUNDS; i++) {
      for (const key in object) {
        object[key];
      }
    }
    const keys = drainInputRecords().map(record => record.key);
    setInputRecording(false);
    assertEq([...new Set(keys)].join(), told, `${make}`);
  }
}

function valuesOfOthers() {
  const text = cookie("private");
  const passOn = {get: (target, key) => key === "c" ? text : target[key]};
  for (const [what, object] of Object.entries({
    "a getter": {q: input("x"), get c() { return text; }},
    "a prototype": {__proto__: {c: text}, q: input("x")},
    "a class": new class { q = input("x"); get c() { return text; } }(),
    "a trap": new Proxy({q: input("x")}, passOn),
  })) {
    setInputRecording(true);
    object.c;
    object.q;
    const records = drainInputRecords().filter(r => r.kind === "property");
    setInputRecording(false);
    assertEq(records.some(r => r.value === "private"), false, what);
    assertEq(records.some(r => r.key === "q" && r.value === "x"), true, what);
  }
}

// The text of a pattern is the key of its records, but not when it is of a cookie.
function patternsOfACookie() {
  setInputComparisonsEnabled(true);
  setInputRecording(true);
  new RegExp("^" + cookie("private")).test(input("x"));
  new RegExp("^own").test(input("x"));
  const [record, own] = drainInputRecords().filter(r => r.kind === "compare");
  setInputRecording(false);
  setInputComparisonsEnabled(false);
  // As for each comparison of two inputs, the record tells the sources of both.
  assertEq(JSON.stringify(record).includes("private"), false);
  assertEq(own.key, "^own");
}

setInputObjectsEnabled(true);
try {
  numbersInJSON();
  keysOfACookie();
  namesOfACookie();
  valuesOfOthers();
  patternsOfACookie();
} finally {
  setInputRecording(false);
  setInputObjectsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
