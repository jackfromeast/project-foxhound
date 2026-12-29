// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Pages read their parameters through one function, so a read tells who called
// it. Every tier tells the same callers, also those that it inlined, and the stack
// of Error says which they are. Run this under every tier configuration:
// jstests.py --jitflags=all non262/taint

const MAX = 8;
const ROUNDS = 1500;
const fake = new FakeDOMObject();

let truth = null;

function read(name) {
  if (truth) {
    truth.stack = new Error().stack;
  }
  return fake.doFoo(name);
}
// Too few arguments, and a frame more in each tier.
function through(name, unused, unusedToo) { return read(name); }

// The frames below read(), as the stack of an error has them. What stands behind
// an asynchronous boundary is no caller.
function callersInStack(stack) {
  const frames = stack.trimEnd().split("\n").slice(1);
  const end = frames.findIndex(frame => /^[^@]*\*/.test(frame));
  return frames.slice(0, end < 0 ? frames.length : end).slice(0, MAX);
}

class Base {
  constructor(name) { read(name); }
  static make(name) { return new this(name); }
}
class Derived extends Base {
  constructor(name) { super(name); this.own = 1; }
  get value() { return read("value"); }
  set value(name) { read(name); }
  [Symbol.toPrimitive]() { return read("primitive"); }
  *[Symbol.iterator]() { yield read("iterator"); }
}
const deep = n => n === 0 ? read("deep") : deep(n - 1);
const object = new Derived("start");
const trap = new Proxy({}, {get: (target, name) => read(name)});
const bound = through.bind(null, "bound");
const inEval = eval("(name => through(name))");
const inFunction = new Function("through", "return function inner(name) { return through(name); }")(through);

const CASES = {
  "a function": () => through("function"),
  "two on one line": () => { through("one"); through("two"); },
  "ten deep": () => deep(10),
  "a getter": () => object.value,
  "a setter": () => { object.value = "setter"; },
  "a class": () => new Derived("class"),
  "a static method": () => Derived.make("static"),
  "a primitive": () => `${object}`,
  "an iterator": () => { for (const one of object) { through("in the loop"); } },
  "a spread": () => [...object],
  "map": () => ["map"].map(name => read(name)),
  "forEach of a method": () => ["forEach"].forEach(through),
  "sort": () => [1, 2].sort((a, b) => { read("sort"); return a - b; }),
  "replace": () => "a".replace(/a/, () => { read("replace"); return "b"; }),
  "Reflect.apply": () => Reflect.apply(through, null, ["apply"]),
  "call": () => through.call(null, "call"),
  "a bound function": () => bound(),
  "spread arguments": () => through(...["spread"]),
  "a trap": () => trap.trapped,
  "JSON.parse": () => JSON.parse("[1]", (key, value) => { read("reviver"); return value; }),
  "toJSON": () => JSON.stringify({toJSON() { return read("toJSON"); }}),
  "eval": () => inEval("eval"),
  "new Function": () => inFunction("new Function"),
  "direct eval": () => eval("read('direct eval')"),
  "finally": () => { try { throw 1; } catch { through("catch"); } finally { through("finally"); } },
  "a tag": () => through`tag`,
};

function records(run) {
  setInputRecording(true, MAX);
  try {
    run();
    return drainInputRecords();
  } finally {
    setInputRecording(false);
  }
}
const repeat = (run, times) => records(() => {
  for (let i = 0; i < times; i++) {
    run();
  }
});

// Which callers each hash of a stack stood for.
const meaning = new Map();
function assertHash(record, what) {
  const callers = record.callers.join("\n");
  const known = meaning.get(record.stackHash) ?? callers;
  assertEq(known, callers, `${what}: one hash, one list of callers`);
  meaning.set(record.stackHash, callers);
}

for (const [what, run] of Object.entries(CASES)) {
  // One run for the truth, from the same line. Of several reads in it the last one
  // tells.
  let stack = "";
  const [first, all] = [1, ROUNDS].map(times => {
    truth = times === 1 ? {stack} : null;
    const told = repeat(run, times);
    stack = truth?.stack ?? stack;
    return told;
  });
  const each = first.length;
  assertEq(each > 0, true, what);
  assertEq(first.at(-1).callers.join("\n"), callersInStack(stack).join("\n"), what);
  assertEq(all.length, each * ROUNDS, what);
  all.forEach((record, i) => {
    assertEq(record.callers.join("\n"), first[i % each].callers.join("\n"),
             `${what} of tier ${record.tier}`);
    assertHash(record, what);
  });
}

// One place that reads many names for many callers.
function getParam(name) { return fake.doFoo(name); }
const NAMES = Array.from({length: 60}, (_, i) => `name${i}`);
const askers = NAMES.map((name, i) =>
  new Function("getParam", `${"\n".repeat(i)}return function ask${i}() { return getParam("${name}"); }`)(getParam));
const asked = records(() => {
  for (let i = 0; i < ROUNDS; i++) {
    for (const ask of askers) {
      ask();
    }
  }
});
assertEq(asked.length, NAMES.length * ROUNDS);
asked.forEach((record, i) => {
  const n = i % NAMES.length;
  assertEq(record.key, NAMES[n]);
  assertEq(record.callers[0].startsWith(`ask${n}@`), true, record.callers[0]);
  assertEq(record.callers[0].split(":").at(-2), String(n + 3), record.callers[0]);
  assertHash(record, record.key);
});
// At any time each of the callers has a hash of its own.
assertEq(new Set(asked.slice(-NAMES.length).map(r => r.stackHash)).size, NAMES.length);

// An asynchronous function has no caller but the queue, which records() runs here.
async function later() {
  await null;
  return through("later");
}
const [late] = records(() => {
  later();
  drainJobQueue();
});
assertEq(late.callers.map(caller => caller.split("@")[0]).join(), "through,later,,records,");
assertEq(late.callers[2].split(":").at(-2), "156", "where the queue is run");

// For the check of a message the last caller is the outermost one, however deep
// the check is.
for (const depth of [0, 1, 5, 6, 7, 8, 30]) {
  const run = () => { const listener = () => deep(depth); listener(); };
  const outermost = times => {
    setInputRecording(true, MAX, true);
    for (let i = 0; i < times; i++) {
      run();
    }
    const told = drainInputRecords();
    setInputRecording(false);
    return told;
  };
  const [first, all] = [1, ROUNDS].map(times => {
    truth = times === 1 ? {stack: ""} : null;
    const told = outermost(times);
    if (truth) {
      const frames = truth.stack.trimEnd().split("\n").slice(1);
      const expected = frames.length > MAX ? [...frames.slice(0, MAX - 1), frames.at(-1)] : frames;
      assertEq(told[0].callers.join("\n"), expected.join("\n"), `${depth} deep`);
    }
    return told;
  });
  truth = null;
  for (const record of all) {
    assertEq(record.callers.join("\n"), first[0].callers.join("\n"),
             `${depth} deep, tier ${record.tier}`);
  }
}

// A page cannot see it.
let seen = 0;
Error.prepareStackTrace = () => { seen++; };
Object.defineProperty(through, "name", {get() { seen++; return "seen"; }});
const [quiet] = records(() => through("quiet"));
assertEq(seen, 0);
assertEq(quiet.callers[0].startsWith("through@"), true);
delete Error.prepareStackTrace;

if (typeof reportCompare === "function")
  reportCompare(true, true);
