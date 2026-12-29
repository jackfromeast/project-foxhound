// |reftest| skip-if(!xulRuntime.shell) -- needs setNameLookupsEnabled
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A name that nothing has up to Object.prototype can be supplied by whoever can
// write there. Each lookup that finds nothing makes a record, in every tier: no
// stub, no cache and no shortcut of the engine answers one by itself. Run this
// under every tier configuration: jstests.py --jitflags=all non262/taint

const ROUNDS = 1500;

function drain() {
  return drainInputRecords().filter(r => r.kind === "undefined_property_lookup");
}
function record(run, times = 1) {
  setInputRecording(true);
  try {
    for (let i = 0; i < times; i++) {
      run(i);
    }
    return drain();
  } finally {
    setInputRecording(false);
  }
}
const told = r => `${r.operation} ${r.key} on ${r.table}`;

class Base {}
class Derived extends Base {
  superName() { return super.inSuper; }
  superElement(name) { return super[name]; }
}
const derived = new Derived();
const object = {known: 1};
const computed = ["com", "puted"].join("");
// Objects of 40 shapes, and 40 names.
const shapes = Array.from({length: 40}, (_, i) => ({[`own${i}`]: 1, known: 1}));
const names = Array.from({length: 40}, (_, i) => `name${i}`);
const replacements = {c: "d"};
const proxy = new Proxy(object, {});
const behindProxy = Object.create(new Proxy({}, {}));
const missing = (...found) => found;

// Each way of asking, and what one call tells.
const ASKED = {
  "a property": [() => object.name, missing("GetProp name on Object")],
  "a chain": [() => object.inChain?.b, missing("GetProp inChain on Object")],
  "a method": [() => object.method?.(), missing("GetProp method on Object")],
  "a computed name": [() => object[computed], missing("GetElem computed on Object")],
  "a written one": [() => { const o = {}; o.sum += 1; o.or ||= 1; o.nullish ??= 1; },
                    missing("GetProp sum on Object", "GetProp or on Object", "GetProp nullish on Object")],
  "a default": [() => { const {known, first = 1, [computed]: second = 2} = object; },
                missing("GetProp first on Object", "GetElem computed on Object")],
  "a parameter": [() => (({inParameter = 1}) => 1)(object), missing("GetProp inParameter on Object")],
  "a rest": [() => { const {inRest, ...rest} = object; }, missing("GetProp inRest on Object")],
  "super": [() => derived.superName(), missing("GetProp inSuper on Derived")],
  "super with a computed name": [() => derived.superElement(computed), missing("GetElem computed on Derived")],
  "in": [() => "inIn" in object, missing("In inIn on Object")],
  "in with a computed name": [() => computed in object, missing("In computed on Object")],
  "typeof": [() => typeof undeclared === "undefined", missing("Name undeclared on Object")],
  "a bare name": [() => { try { undeclaredToo; } catch {} }, missing("Name undeclaredToo on Object")],
  "a counter": [() => { try { undeclaredCounter++; } catch {} }, missing("Name undeclaredCounter on Object")],
  "a loop": [() => { for (const name in object) {} }, missing("ForIn null on Object")],
  "a loop over a list": [() => { for (const name in [1]) {} }, missing("ForIn null on Array")],
  "a list": [() => [1].ofList, missing("GetProp ofList on Array")],
  "a function": [() => record.ofFunction, missing("GetProp ofFunction on Function")],
  "a text": [() => "text".ofText, missing("GetProp ofText on String")],
  "a text with a computed name": [() => "text"[computed], missing("GetElem computed on String")],
  "a number": [() => (5).ofNumber, missing("GetProp ofNumber on Number")],
  "a boolean": [() => true.ofBoolean, missing("GetProp ofBoolean on Boolean")],
  "a BigInt": [() => 5n.ofBigInt, missing("GetProp ofBigInt on BigInt")],
  "a symbol": [() => Symbol.iterator.ofSymbol, missing("GetProp ofSymbol on Symbol")],
  "40 shapes": [i => shapes[i % 40].ofShape, missing("GetProp ofShape on Object")],
  "40 shapes and a computed name": [i => shapes[i % 40][computed], missing("GetElem computed on Object")],
  "in with 40 shapes": [i => "inShape" in shapes[i % 40], missing("In inShape on Object")],
  "a found one and a missing one": [i => { const o = i % 2 ? {sometimes: 1} : {}; delete o.sometimes; return o.sometimes; },
                                    missing("GetProp sometimes on Object")],
  "a proxy": [() => proxy.ofProxy, missing("GetProp ofProxy on Proxy")],
  "in a proxy": [() => "inProxy" in proxy, missing("In inProxy on Proxy")],
  "a proxy as the prototype": [() => behindProxy.behind, missing("GetProp behind on Object")],
  "Reflect.get": [() => Reflect.get(object, "byReflect"), missing("Call byReflect on Object")],
  "Reflect.has": [() => Reflect.has(object, "hasReflect"), missing("Call hasReflect on Object")],
  "a descriptor": [() => Object.defineProperty({}, "a", {value: 1}),
                   missing(...["enumerable", "configurable", "writable", "get", "set"].map(name => `Call ${name} on Object`))],
  "an error": [() => new Error("", {}), missing("Call cause on Object")],
  "a result of next": [() => { let n = 0; for (const x of {[Symbol.iterator]: () => ({next: () => n++ ? {done: true} : {value: 1}})}) {} },
                       missing("GetProp done on Object")],
  "a table of replacements": [() => "ab".replace(/./g, found => replacements[found]),
                              missing("GetElem a on Object", "GetElem b on Object")],
  "arguments": [function() { return (function() { return arguments.ofArguments; })(1, 2); }, missing("GetProp ofArguments on Object")],
  "Object.prototype itself": [() => Object.prototype.ofItself, missing("GetProp ofItself on Object")],
  "with": [new Function("object", "return () => { with (object) { return typeof inWith + known; } }")(object),
           missing("Name inWith on Object")],
  "a list out of an object": [() => Array.from({}), missing("Call length on Object")],
};

setNameLookupsEnabled(true, false);
for (const [what, [run, expected]] of Object.entries(ASKED)) {
  const records = record(run, ROUNDS);
  const counts = {};
  for (const r of records) {
    counts[told(r)] = (counts[told(r)] ?? 0) + 1;
    assertEq(r.present, false, what);
  }
  assertEq(JSON.stringify(counts), JSON.stringify(Object.fromEntries(expected.map(text => [text, ROUNDS]))), what);
  assertEq(new Set(records.map(r => `${told(r)}:${r.sourceStart}:${r.pcOffset}:${r.line}:${r.column}`)).size,
           expected.length, `${what}: one place`);
}

// One place that asks for many names, and one that finds some of them.
const table = {name3: 1, name5: undefined};
const counts = new Map();
for (const {key} of record(i => table[names[i % 40]], 4000)) {
  counts.set(key, (counts.get(key) ?? 0) + 1);
}
assertEq(counts.size, 38);
assertEq([...counts.values()].every(count => count === 100), true);
assertEq(counts.has("name3") || counts.has("name5"), false);

// Of 40 shapes most have the name, so that one stub serves them all.
const mixed = Array.from({length: 40}, (_, i) => ({[`own${i}`]: 1, ...(i % 4 ? {mostly: i} : {})}));
const MIXED = {
  "a property": i => mixed[i % 40].mostly,
  "a computed name": i => mixed[i % 40][["most", "ly"].join("")],
  "in": i => "mostly" in mixed[i % 40],
  "a getter among them": i => { const o = mixed[i % 40]; return (i % 80 > 40 && i % 4 ? {__proto__: o, get mostly() { return 1; }} : o).mostly; },
};
for (const [what, run] of Object.entries(MIXED)) {
  assertEq(record(run, 8000).filter(({key}) => key === "mostly").length, 2000, `40 shapes, ${what}`);
}

// What a builtin asks an object for. A proxy in its chain tells it without the
// records, so a shortcut that answers by itself shows here.
const engineAlone = new Set(["then", "toJSON", "return", "throw"]);
const BUILTINS = {
  "Array.from": o => Array.from(o),
  "map": o => Array.prototype.map.call(o, x => x),
  "concat": o => [].concat(o),
  "join": o => Array.prototype.join.call(o),
  "includes": o => Array.prototype.includes.call(o, 1),
  "at": o => Array.prototype.at.call(o, 0),
  "toSorted": o => Array.prototype.toSorted.call(o),
  "Object.create": o => Object.create(null, {a: o}),
  "Object.defineProperties": o => Object.defineProperties({}, {a: o}),
  "Reflect.defineProperty": o => Reflect.defineProperty({}, "a", o),
  "Reflect.apply": o => Reflect.apply(() => {}, null, o),
  "Function.prototype.apply": o => (() => {}).apply(null, o),
  "Error": o => new Error("", o),
  "TypeError": o => new TypeError("", o),
  "AggregateError": o => new AggregateError([], "", o),
  "Error.prototype.toString": o => Error.prototype.toString.call(o),
  "String.raw": o => String.raw(o),
  "RegExp.prototype.toString": o => RegExp.prototype.toString.call(o),
  "flags": o => Object.getOwnPropertyDescriptor(RegExp.prototype, "flags").get.call(o),
  "Uint8Array": o => new Uint8Array(o),
  "Uint8Array.from": o => Uint8Array.from(o),
  "ArrayBuffer": o => new ArrayBuffer(8, o),
  "Iterator.from": o => Iterator.from(o),
  "JSON.stringify": o => JSON.stringify(o),
  "JSON.stringify inside": o => JSON.stringify([o]),
  "Promise.resolve": o => Promise.resolve(o),
  "async": o => (async () => o)(),
  "await": o => (async () => await o)(),
  "a handler": o => { const p = new Proxy({}, o); return [p.a, "a" in p, p.a = 1, delete p.a, Object.keys(p)]; },
};
if (typeof Intl === "object") {
  for (const name of ["Collator", "DateTimeFormat", "DisplayNames", "DurationFormat", "ListFormat", "Locale",
                      "NumberFormat", "PluralRules", "RelativeTimeFormat", "Segmenter"]) {
    if (Intl[name]) {
      BUILTINS[`Intl.${name}`] = o => new Intl[name]("en", o);
    }
  }
}
for (const [what, run] of Object.entries(BUILTINS)) {
  const asked = [];
  const ask = (target, name) => { if (typeof name === "string") { asked.push(name); } };
  const note = new Proxy(Object.prototype, {
    get(target, name, receiver) { if (!(name in target)) { ask(target, name); } return Reflect.get(target, name, receiver); },
    has(target, name) { if (!(name in target)) { ask(target, name); } return name in target; },
  });
  const attempt = o => { try { run(o); } catch {} };
  setNameLookupsEnabled(false, false);
  attempt(Object.create(note));
  setNameLookupsEnabled(true, false);
  const isTrap = what === "a handler";
  const isName = name => !engineAlone.has(name) && !/^\d+$/.test(name) && !(isTrap && name in Reflect);
  const expected = JSON.stringify(asked.filter(isName));
  for (const r of [record(() => attempt({})), record(() => attempt({}), 200).slice(-asked.filter(isName).length || Infinity)]) {
    assertEq(JSON.stringify(r.filter(({operation}) => operation === "Call").map(({key}) => key)), expected, what);
  }
}

// What makes no record.
const cookie = String.tainted("secret", "document.cookie");
const input = String.tainted("input", "location.hash");
Object.prototype.supplied = 1;
const QUIET = {
  "a name that is there": () => [object.known, "known" in object, object.toString, object.supplied, "a".length],
  "one that is there and undefined": () => ({there: undefined}).there,
  "own names only": () => [Object.hasOwn(object, "own1"), object.hasOwnProperty("own2"), Object.keys(object),
                           {...object}, Object.assign({}, object), Object.getOwnPropertyDescriptor(object, "own3")],
  "an object without prototype": () => { const o = Object.create(null); for (const name in o) {} return [o.name, "name" in o]; },
  "a number": () => [[1][5], object[7], "text"[9], 3 in [1], object["12"], [1][-1], object[1.5], object["-2"], object[2 ** 40]],
  "a symbol": () => [object[Symbol.toStringTag], Symbol.iterator in object],
  "a deletion": () => delete neverDeclared,
  "a write": () => { const o = {}; o.written = 1; delete o.never; },
  "a variable": () => evaluate("var declaredHere = declaredHere || {}; function declaredToo() {}"),
  "a loop that ends": () => { for (const x of [1, 2]) { break; } },
  "a method that the engine looks for": () => [Promise.resolve({}), JSON.stringify({a: {}}), new Proxy({}, {}).toString],
  "a name out of a cookie": () => [object[cookie], cookie in object, "text"[cookie], (5)[cookie], proxy[cookie],
                                   cookie in proxy, Reflect.get(object, cookie), Reflect.has(object, cookie),
                                   shapes[3][cookie]],
  "a name that is an input": () => [object[input], input in object, "text"[input], Reflect.get(object, input)],
};
for (const [what, run] of Object.entries(QUIET)) {
  assertEq(record(run, ROUNDS).map(told).join(), "", what);
}
delete Object.prototype.supplied;

// Turning it on discards what was compiled, and turning it off ends the records.
function late(o) { return [o.lateName, "lateIn" in o, typeof lateGlobal]; }
setNameLookupsEnabled(false, false);
assertEq(record(() => late(object), 3 * ROUNDS).length, 0);
setNameLookupsEnabled(true, false);
assertEq(record(() => late(object), ROUNDS).length, 3 * ROUNDS);
setNameLookupsEnabled(false, false);
assertEq(record(() => late(object), ROUNDS).length, 0);

// The page sees the same: the results, and the order in which its getters and
// its traps run.
function trace(run) {
  const log = [];
  const handler = new Proxy({}, {get(target, trap) { log.push(trap); return Reflect[trap]; }});
  const watched = new Proxy({a: 1, get b() { log.push("getter b"); return this.missing; }}, handler);
  const child = Object.create(watched, {own: {get() { log.push("getter own"); return super.toString; }}});
  let result;
  try {
    result = String(run(watched, child));
  } catch (error) {
    result = String(error);
  }
  return `${log.join()} ${result}`;
}
const TRACED = [
  (o, child) => [o.missing, o.b, child.missing, child.own, child.b],
  (o, child) => ["missing" in o, "missing" in child, "a" in child],
  (o, child) => { const all = []; for (const name in child) { all.push(name); } return all; },
  (o, child) => Reflect.get(child, "missing", {}),
  (o, child) => { with (child) { return typeof missing + a; } },
  (o, child) => undeclaredInTrace,
  (o, child) => null.missing,
  (o, child) => new Error("", child).cause,
  (o, child) => Object.defineProperty({}, "a", child).a,
  (o, child) => [...child],
  (o, child) => JSON.stringify([o, child]),
];
for (const run of TRACED) {
  const without = trace(run);
  setNameLookupsEnabled(true, true);
  for (let i = 0; i < 200; i++) {
    assertEq(trace(run), without, String(run));
  }
  setNameLookupsEnabled(false, false);
}

// Who asked, when one function asks for all names.
function lookUp(o, name) { return o[name]; }
const callers = names.map((name, i) => evaluate(`(function caller${i}(o) { return lookUp(o, "${name}"); })`));
setNameLookupsEnabled(true, false);
setInputRecording(true, 1);
for (let i = 0; i < 100; i++) {
  callers.forEach(caller => caller(object));
}
const asking = drain();
setInputRecording(false);
setNameLookupsEnabled(false, false);
assertEq(asking.length, 4000);
for (const {key, callers: [caller]} of asking) {
  assertEq(caller.startsWith(`caller${key.slice(4)}@`), true, key);
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
