// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A program computes the same with tainted and with untainted text, with the
// records of inputs on and off. Each program runs random operations on texts,
// also on those that its earlier steps made. The test compares what a page can
// see: values and their types, the order and the attributes of keys, errors
// with their stacks, and the calls of the page's own code. It prints the steps
// that a program needs to differ. Run it under every tier configuration:
// jstests.py --jitflags=all non262/taint
// Other programs: js -e 'var FIRST = 1000, PROGRAMS = 5000' no-side-effects-random.js

var FIRST = globalThis.FIRST ?? 1;
var PROGRAMS = globalThis.PROGRAMS ?? 120;
const STEPS = 6;
const HOT_ROUNDS = 40;
const LONGEST = 500;

const TEXTS = [
  "a=1&b=%3Cimg%3E&c=x", "<b>one</b> two", "\u00e9\u4e2d%u0041 +z", "  Pad_Me  ", "/p/a?x=y#z",
  '{"k":"v","n":["p","q"],"a":{"b":1}}', "ab".repeat(24), "k", "", "0", "1", "42", "-0", "1e3",
  "length", "__proto__", "constructor", "prototype", "use strict", "toString", "NFC", "en-US", "true", "null", "a,b,,c",
  "\ud83d\ude00 \ud83d", "(a+)(b)?", "[", "%E0%A4%A", "2026-12-27T01:02:03Z",
    "I\u0130i\u0131\u00df",
  "foo bar foo", "1+1", "\u0000\u0001", "aabbab", "\u200b\u00a0x\u2028",
];
const SOURCES = ["location.search", "window.name", "document.cookie", "localStorage.getItem",
                 "MessageEvent", "MessageEvent.origin", "manual"];

const taintedBy = (text, i) => text && String.tainted(text, SOURCES[i % SOURCES.length]);
const half = text => text.length >> 1;
const MARKS = {
  none: text => text,
  whole: taintedBy,
  head: (text, i) => taintedBy(text.slice(0, half(text)), i) + text.slice(half(text)),
  tail: (text, i) => text.slice(0, half(text)) + taintedBy(text.slice(half(text)), i),
  pieces: (text, i) => Array.from({length: text.length},
    (_, j) => j % 3 ? text[j] : taintedBy(text[j], i + j)).join(""),
};

const REGEXPS = [/a/g, /(\w)(\w)/, /(?<x>\w)=(?<y>\w)/g, /\s+/y, /[^]$/u, /(?:)/g, /b(?=a)|z/gi];
const regExpOf = n => new RegExp(REGEXPS[n % 7]);
const FORMS = ["NFC", "NFD", "NFKC", "NFKD"];
const LOCALES = ["tr", "en", "lt", undefined];
const ODD = [null, undefined, NaN, true, 1.5, -1, [], ["a"], {}, Infinity, 2 ** 31, -0];
const quoted = text => JSON.stringify(text);
const attempt = run => { try { return run(); } catch (e) { return e.message; } };

// Objects whose code writes into the log of the run.
const speaker = (log, name, text) => ({toString() { log.push(name); return text; }});
const primitive = (log, name, value) =>
  ({[Symbol.toPrimitive](hint) { log.push(`${name} ${hint}`); return value; }});
const TRAPS = ["get", "set", "has", "deleteProperty", "ownKeys", "getOwnPropertyDescriptor",
               "defineProperty"];
const watched = (log, target) => new Proxy(target, Object.fromEntries(TRAPS.map(trap =>
  [trap, (object, ...rest) => {
    log.push([trap, ...rest.map(x => typeof x == "object" ? typeof x : typeof x + String(x))]);
    return Reflect[trap](object, ...rest);
  }])));

// Each operation takes two texts, a number below 12 and the log.
const OPERATIONS = {
  concat: (a, b, n) => a + b + n + a,
  template: (a, b) => `${a}-${b}`,
  concatMethod: (a, b, n) => a.concat(b, n, null),
  plusLoop: (a, b, n) => { let s = ""; for (let i = 0; i < n; i++) s += i % 2 ? a : b[i];
    return s; },
  slice: (a, b, n) => a.slice(n - 6, n),
  substring: (a, b, n) => a.substring(n, 3),
  substr: (a, b, n) => a.substr(n - 4, 5),
  characters: (a, b, n) => [a[n], a.charAt(n), a.at(-n), a.charCodeAt(n), a.codePointAt(n),
    a.length],
  split: (a, b) => a.split(b),
  splitText: (a, b, n) => a.split(["", ",", "a", "&"][n % 4], n > 8 ? n : undefined),
  splitRegExp: (a, b, n) => a.split(regExpOf(n)),
  join: (a, b, n) => [a, n, b, null, undefined, [a]].join(b.slice(0, 2)),
  arrayFrom: a => Array.from(a, c => c + c),
  forOf: a => { let s = ""; for (const c of a) s = c + s; return s; },
  replaceText: (a, b) => a.replace(b, "[$&$`$']"),
  replaceWith: (a, b) => a.replace("a", b),
  replaceRegExp: (a, b, n) => a.replace(regExpOf(n), [b, "$2$1", "<$&>", "$<x>$$"][n % 4]),
  replaceCall: (a, b, n, log) => a.replace(regExpOf(n), (...x) => { log.push(show(x)); return b; }),
  replaceAll: (a, b) => a.replaceAll(b.slice(0, 1), "-$&-"),
  replaceAllCall: (a, b, n) => a.replaceAll(b.slice(0, 1), () => n),
  replaceAllError: a => a.replaceAll(/a/, "b"),
  cases: a => [a.toUpperCase(), a.toLowerCase()],
  casesLocale: (a, b, n) => [a.toLocaleUpperCase(LOCALES[n % 4]),
    a.toLocaleLowerCase(LOCALES[n % 4])],
  trim: a => [a.trim(), a.trimStart(), a.trimEnd()],
  normalize: (a, b, n) => a.normalize(FORMS[n % 4]),
  normalizeText: (a, b) => a.normalize(b),
  repeat: (a, b, n) => a.repeat(n - 1),
  pad: (a, b, n) => [a.padStart(a.length + n, b), a.padEnd(a.length + n, b), a.padStart(n)],
  search: (a, b, n) => [a.includes(b), a.indexOf(b, n - 3), a.lastIndexOf(b, n), a.startsWith(b),
                        a.endsWith(b), a.includes(a.slice(1, 3)), a.localeCompare(b)],
  wellFormed: a => [a.isWellFormed(), a.toWellFormed()],
  html: (a, b) => [a.anchor(b), a.link(b), a.bold()],
  raw: (a, b) => [String.raw({raw: [a, b, a]}, b, 1), String.raw`x${a}\n`],
  codes: a => String.fromCharCode(...Array.from(a.slice(0, 30), c => c.charCodeAt(0))),
  escapes: a => [escape(a), attempt(() => encodeURIComponent(a)), attempt(() => encodeURI(a))],
  unescape: a => unescape(a),
  decode: a => [attempt(() => decodeURI(a)), decodeURIComponent(a)],
  object: (a, b) => [Object(a.slice(0, 4)), Object.keys(a.slice(0, 4)), Object(a)[b], typeof a],
  compare: (a, b) => [a < b, a >= b, a == b, a === b, a !== b, Object.is(a, b), a == [a],
    a == Object(a)],
  compareCopy: a => { const c = a.split("").join("");
    return [c === a, c < a, new Set([a, c]).size]; },
  compareNumber: (a, b, n) => [a == n, a === n, a < n, a == 42, a == 0, a == null, a == 1n,
    a == true],
  truth: (a, b) => [!a, a ? 1 : 2, a || b, a && b, a ?? b],
  switchText: a => { switch (a) { case "k": return 1; case "0": return 2; case "": return 3; } },
  switchNumber: a => { switch (a) { case 0: return 1; case 1: return 2; case 42: return 3; } },
  numbers: a => [Number(a), +a, a - 1, a | 0, a * 2, -a, parseInt(a), parseFloat(a), isNaN(a),
    Math.max(a, 1)],
  bigint: a => BigInt(a),
  date: a => [Date.parse(a), new Date(a).toISOString()],
  symbols: a => [Symbol(a), Symbol.for(a) === Symbol.for(a.split("").join("")),
    Symbol.for(a).description],
  arrayLength: a => { const x = [1, 2, 3]; x.length = a; return x; },
  typedArray: a => { const t = new Uint8Array(3); t[a] = 7; t[1] = a; return [t, t[a], a in t]; },
  odd: (a, b, n) => ["slice", "padStart", "repeat", "split", "replace", "indexOf", "at",
    "match"].map(
    name => attempt(() => a.slice(0, 20)[name](ODD[n]))),
  nullThis: (a, b, n) => String.prototype[["slice", "match", "padEnd", "trim",
    "repeat"][n % 5]].call(null, a),

  literal: (a, b) => ({[a]: 1, [b]: 2, x: a}),
  keyOrder: (a, b) => { const o = {z: 1}; o[a] = 2; o[b] = 3; o[1] = 4; delete o[a]; o[a] = 5;
    return o; },
  keyRead: (a, b) => { const o = {k: 1, length: 2, 0: 3, 42: 4};
    return [o[a], b in o, Object.hasOwn(o, a)]; },
  keyDelete: a => { const o = {k: 1, 0: 2}; return [delete o[a], o]; },
  keyOfArray: (a, b) => { const x = [1, 2, 3]; x[a] = b; return [x, x.length, x[a], x.at(a)]; },
  keyOfNull: a => null[a],
  keyInherited: (a, b) => { const o = Object.create({[a]: 1}); o[b] = a;
    return [o, o[a], a in o]; },
  keyFrozen: a => { "use strict"; const o = Object.freeze({k: 1}); o[a] = 2; return o; },
  keyDefined: (a, b) => Object.defineProperty({}, a, {value: b}),
  assign: (a, b) => [Object.assign({x: 1}, {[a]: b}, a), {...{[b]: a}, ...a.slice(0, 3)}],
  rest: (a, b) => { const {[a]: x, ...others} = {[a]: 1, [b]: 2, z: a}; return [x, others]; },
  entries: (a, b) => [Object.entries({[a]: b, [b]: a}), Reflect.ownKeys({[a]: 1,
    [Symbol.iterator]: 2})],
  fromEntries: (a, b) => Object.fromEntries([[a, b], [b, a]]),
  groupBy: (a, b) => [Object.groupBy([a, b, "x"], x => x), Map.groupBy([a, b, a], x => x)],
  forIn: (a, b) => { const k = []; const o = {[a]: 1, x: 2, [b]: 3};
    for (const x in o) k.push(x, o[x]); return k; },
  classKeys: (a, b) => Reflect.ownKeys(class { static [a + "!"] = 1; static [b + "?"]() {} }),
  functionNames: (a, b) => { const o = {[a]() {}, get [b]() {}};
    return Object.values(Object.getOwnPropertyDescriptors(o)).map(d => (d.value ?? d.get)?.name); },
  callMissing: a => ({})[a](1),
  throwText: (a, b) => { throw new Error(a, {cause: b}); },
  stack: a => (function inner(x) { return new Error(x).stack; })(a),
  weak: a => new WeakMap([[a, 1]]),
  argumentsObject: (a, b) => (function (x) { arguments[0] = b;
    return [x, arguments.length, arguments]; })(a),
  proxyKeys: (a, b, n, log) => { const p = watched(log, {k: 1});
    return [p[a], a in p, p[b] = a, delete p[a], Object.keys(p)]; },
  proxyCopy: (a, b, n, log) => { const p = watched(log, {k: a, [b]: 1});
    return [JSON.stringify(p), {...p}]; },
  counts: a => { const o = {}; for (const c of a) o[c] = (o[c] || 0) + 1; return o; },
  manyShapes: (a, b) => { let n = 0; for (let i = 0; i < 20; i++) {
    const o = {["k" + i]: 1, [a]: i}; n += o[a] + (b in o); } return n; },

  includes: (a, b) => { const x = ["k", a, , 1];
    return [x.includes(b), x.indexOf(b), x.lastIndexOf(a)]; },
  sort: (a, b) => [[a, b, "m", 3].sort(), [...a.slice(0, 30)].sort().join("")],
  sortCall: (a, b, n, log) => [b, "q", a].sort((x, y) => { log.push(show([x, y]));
    return x < y ? -1 : 1; }),
  arrays: (a, b, n) => [[a].concat(b, [[a]]).flat(), [a, b].with(n % 2, "x"), [...a.slice(0,
    5)].reverse()],
  joinCycle: (a, b) => { const x = [a, b]; x.push(x); return String(x); },
  map: (a, b) => { const m = new Map([[a, 1], [b, 2], ["k", 3]]);
    return [m, m.get(a), m.has("0"), m.delete(b), m.size]; },
  mapNumbers: (a, b, n) => { const m = new Map([[n, 1], [String(n), 2]]);
    return [m.get(a), m.get(+a)]; },
  mapCopy: (a, b) => { const m = new Map([[a, b], [b, a]]); const k = [];
    for (const [x, y] of m) k.push(x, y); return [k, new Map(m)]; },
  set: (a, b) => { const s = new Set([a, "k", ...b.slice(0, 5)]);
    return [s, s.has(b), s.union(new Set([b]))]; },

  parse: a => JSON.parse(a),
  parseObject: (a, b) => JSON.parse(`{${quoted(a)}: ${quoted(b)}, "l": [${quoted(a)}], "0": 1}`),
  parseCall: (a, b, n, log) => JSON.parse(quoted({[a]: b, l: [1, a]}), function (k, v, c) {
    log.push(show([k, v, c])); return v; }),
  stringify: (a, b) => JSON.stringify({[a]: b, [b]: [a, null, undefined], z: 1}),
  stringifyMore: (a, b, n) => [JSON.stringify({[a]: [b]}, null, b), JSON.stringify({[a]: b,
    k: 1}, ["k", a], n)],
  stringifyCall: (a, b, n, log) => JSON.stringify({[a]: b}, (k, v) => { log.push(show([k, v]));
    return v; }),
  clone: (a, b) => deserialize(serialize({[a]: b, m: new Map([[a, b]]), s: Object(a)})),

  regExp: (a, b) => { const r = new RegExp(a, "g"); return [r.source, r.exec(b), r.lastIndex]; },
  exec: (a, b, n) => { const r = regExpOf(n);
    return [r.exec(a), r.lastIndex, r.test(b), r.lastIndex]; },
  match: (a, b, n) => [a.match(regExpOf(n)), a.search(regExpOf(n))],
  matchText: (a, b) => a.match(b),
  matchAll: a => [...a.matchAll(/(\w)(.)?/g)].slice(0, 5),
  lastMatch: a => { /(\w)=(\w)/.exec(a);
    return [RegExp.$1, RegExp.lastMatch, RegExp.leftContext, RegExp.input]; },
  execReplaced: (a, b, n, log) => { const r = /a/g; r.exec = function (s) {
    log.push(r.lastIndex); return RegExp.prototype.exec.call(this, s); };
    return [r[Symbol.replace](a, b), r[Symbol.match](a)]; },

  evalText: a => (0, eval)(a),
  evalObject: (a, b) => (0, eval)(`({${quoted(a)}: ${quoted(b)}, x: [1], k: 2, length: 3})`),
  evalRest: (a, b) => (0, eval)(`(({${quoted(a)}: x, ${quoted(b)}: y, ...z}) => [x, y, z])`)({[a]: 1, k: 2}),
  evalClass: (a, b) => (0, eval)(`(class { ${quoted(a)}() { return 1; } static ${quoted(b)} = 2; k() {} })`),
  evalDirective: a => (0, eval)(`${quoted(a)}; (function () { return typeof this; })()`),
  evalLazy: (a, b) => (0, eval)(`(function () { return function () { ${quoted(a)};
    return function () { return [typeof this, ${quoted(b)}]; }; }; })()()()`),
  functionText: (a, b) => { const f = new Function("x", `return x + ${quoted(a)}`);
    return [f(b), String(f)]; },
  compileError: a => new Function("var = " + a),
  intl: (a, b) => [[a, b, "\u00e4"].sort(new Intl.Collator("de").compare),
    new Intl.NumberFormat("en").format(a)],
  intlError: a => new Intl.DateTimeFormat(a, {timeZone: "UTC"}).format(0),

  callsAsKey: (a, b, n, log) => { const o = {[speaker(log, "key", a)]: 1};
    return [o, o[primitive(log, "read", b)]]; },
  callsAsOperand: (a, b, n, log) => [a + primitive(log, "right", b), a == primitive(log, "equal",
    a), a < primitive(log, "less", b)],
  callsAsArgument: (a, b, n, log) => [a.concat(speaker(log, "concat", b)), a.at(primitive(log,
    "at", 1)), a.includes(speaker(log, "includes", b)), a.split(speaker(log, "split", ","),
    primitive(log, "limit", 2))],
  callsAsNumber: (a, b, n, log) => [a.slice(primitive(log, "slice", 1), primitive(log, "end", n)),
    a.substring(primitive(log, "substring", n)), a.substr(primitive(log, "substr", 1), n),
    a.repeat(primitive(log, "repeat", 2)), a.padStart(primitive(log, "padStart", 40),
    speaker(log, "fill", b)), a.padEnd(primitive(log, "padEnd", 40), b)],
  callsAsPattern: (a, b, n, log) => [a.replace(speaker(log, "replace", b), speaker(log, "with", "x")),
    a.replaceAll(speaker(log, "replaceAll", b.slice(0, 1)), speaker(log, "with", "x")),
    a.match(speaker(log, "match", "a")), a.search(speaker(log, "search", "a"))],
  callsAsCallback: (a, b, n, log) => { const call = Object.assign(() => b, speaker(log, "call", ""));
    const regExp = Object.defineProperties(regExpOf(n), {source: {get() { log.push("source"); }},
      toString: {value() { log.push("toString"); return ""; }}});
    return [a.replace("a", call), a.replaceAll("a", call), a.replace(regExp, call), a.split(regExp),
      a.match(regExp)]; },
  callsAsResult: (a, b, n, log) => { const by = name => ({[Symbol[name]]: () => watched(log, [a, b])});
    return [a.match(by("match")), a.split(by("split")), a.replace(by("replace"))].length; },
  callsAsThis: (a, b, n, log) => [String.prototype.slice.call(speaker(log, "slice", a), 1),
    String.prototype.trim.call(speaker(log, "trim", a))],
};

// All of a value that a page can see, without a call of the page's code. The
// compiler names either the expression or the value in an error, so |message|
// keeps neither.
function show(value, depth = 0) {
  if (typeof value == "string") {
    return quoted(value);
  }
  if (typeof value != "object" && typeof value != "function" || value === null) {
    return Object.is(value, -0) ? "-0" : typeof value + " " + String(value);
  }
  if (depth > 5) {
    return "...";
  }
  const inner = x => show(x, depth + 1);
  const parts = Reflect.ownKeys(value).map(key => {
    const {value: v, get, writable, enumerable,
    configurable} = Object.getOwnPropertyDescriptor(value, key);
    const message = key == "message" && value instanceof Error &&
      v.replace(/, .* is (undefined|null)$|^.* is not a function$|^can't convert .* to primitive type$/s, "");
    return [show(key), key == "stack" ? "" : inner(message === false ? v : message), typeof get,
            writable, enumerable, configurable].join(" ");
  });
  if (value instanceof Map) {
    parts.push(...Array.from(value, ([k, v]) => `${inner(k)} => ${inner(v)}`));
  } else if (value instanceof Set) {
    parts.push(...Array.from(value, inner));
  } else if (value instanceof Error) {
    parts.push(value.name, value.stack);
  } else if (typeof value == "object") {
    parts.push(Object.getPrototypeOf(value)?.constructor?.name, Object.isFrozen(value));
  }
  return `${Object.prototype.toString.call(value)}{${parts.join("; ")}}`;
}

function makeProgram(seed) {
  let state = Math.imul(seed, 0x9e3779b1);
  const below = n => {
    state = Math.imul(state ^ (state >>> 15), 0x2c1b3c6d) + 0x6d2b79f5 | 0;
    return ((state ^ (state >>> 13)) >>> 0) % n;
  };
  const names = Object.keys(OPERATIONS);
  return {
    seed,
    texts: Array.from({length: 4}, () => TEXTS[below(TEXTS.length)]),
    steps: Array.from({length: STEPS}, () => ({
      name: names[below(names.length)], a: below(1000), b: below(1000), n: below(12),
      rounds: below(6) ? 1 : HOT_ROUNDS,
    })),
  };
}

function setRecords(on) {
  setInputObjectsEnabled(on);
  setInputComparisonsEnabled(on);
  setInputCompareCookies(on);
  setInputRecording(on);
  if (!on) {
    drainInputRecords();
  }
}

function runProgram({seed, texts, steps}, {mark, records}) {
  const kept = texts.map((text, i) => MARKS[mark](text, seed + i));
  /reset/.exec("the static properties of RegExp: reset");
  setRecords(records);
  const lines = steps.map(({name, a, b, n, rounds}) => {
    let line, result;
    for (let round = 0; round < rounds; round++) {
      const log = [];
      try {
        result = OPERATIONS[name](kept[a % kept.length], kept[b % kept.length], n, log);
        line = show(result);
      } catch (e) {
        result = undefined;
        line = "throws " + show(e);
      }
      line += ` calls ${log.join(", ")}`;
    }
    for (const text of [result].flat().slice(0, 3)) {
      if (typeof text == "string" && text.length < LONGEST) {
        kept.push(text);
      }
    }
    return `${name}: ${line}`;
  });
  setRecords(false);
  return lines;
}

// The first step in which a run differs from the one without taint and records.
// Both runs come from one place, so that their stacks are equal.
function difference(program, variant) {
  const [plain, other] = [{mark: "none", records: false}, variant].map(v => runProgram(program, v));
  const i = plain.findIndex((line, j) => line !== other[j]);
  return i < 0 ? null : {plain: plain[i], other: other[i]};
}

function withoutNeedlessSteps(program, variant) {
  for (let i = program.steps.length - 1; i >= 0; i--) {
    const shorter = {...program, steps: program.steps.filter((_, j) => j != i)};
    if (difference(shorter, variant)) {
      program = shorter;
    }
  }
  return program;
}

for (let seed = FIRST; seed < FIRST + PROGRAMS; seed++) {
  const program = makeProgram(seed);
  const mark = ["whole", "head", "tail", "pieces"][seed % 4];
  for (const variant of [{mark: "none", records: true}, {mark, records: false}, {mark,
    records: true}]) {
    const found = difference(program, variant);
    if (found) {
      const least = withoutNeedlessSteps(program, variant);
      const {plain, other} = difference(least, variant) ?? found;
      print(JSON.stringify(least, null, 1));
      print(least.steps.map(({name}) => `${name}: ${OPERATIONS[name]}`).join("\n"));
      assertEq(other, plain, `program ${seed}, ${JSON.stringify(variant)}`);
    }
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
