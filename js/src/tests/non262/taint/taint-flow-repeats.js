// |reftest| skip-if(!xulRuntime.shell) -- needs countTaintNodes
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// When a loop only moves text, a flow keeps four rounds of each of its steps,
// and the fourth says that it repeats. Nothing else is left out: different
// joins, different separators, and the order of moves and other steps stay.

const ROUNDS = 4;
const input = text => String.tainted(text, "location.search");

// The steps of a text, the source first, without the calls of this test. The
// text comes in an object, since a call adds a step to a text it is given.
const stepsOf = ({text}) => text.taint[0].flow.toReversed().filter(
    step => step.operation !== "function");
const namesOf = texts => stepsOf(texts).map(step => step.operation).join();
const joinsOf = texts => stepsOf(texts).filter(
    step => step.operation === "concat");

function joinsInALoop() {
  let text = input("a");
  for (let i = 0; i < 4000; i++) {
    text += "b" + i;
  }
  const [source, ...joins] = stepsOf({text});
  assertEq(source.operation, "location.search");
  assertEq(joins.map(join => join.arguments[1]).join(),
           "b0,b1,b2,b3", "the first rounds, with their operands");
  assertEq(joins.map(join => join.repeats ?? false).lastIndexOf(false),
           ROUNDS - 2, "only the last one repeats");
}

// Without the bound a text of n pieces keeps n * n / 2 nodes, here 8 million.
function manyPieces() {
  const PIECES = 4000;
  const parts = Array.from({length: PIECES}, () => input("a"));
  const text = input("a_".repeat(PIECES));
  const built = {
    "+="() {
      let built = "";
      for (const part of parts) {
        built += part + "&";
      }
      return built;
    },
    "replace with a text": () => text.replace(/_/g, " "),
    "replace with a function": () => text.replace(/_/g, () => " "),
    "replace of a run": () => text.replace(/_+/g, " "),
  };
  for (const [name, build] of Object.entries(built)) {
    const {nodes, operations} = countTaintNodes(build());
    assertEq(nodes < 30 * PIECES, true, `${name}: ${nodes} nodes`);
    assertEq(operations < 30 * PIECES, true, `${name}: ${operations}`);
  }
}

function everyMoveRepeats() {
  const long = () => input("a,b,".repeat(100));
  const rounds = {
    slice: text => text.slice(1),
    substr: text => text.substr(1),
    substring: text => text.substring(1),
    split: text => (text + ",c").split(",c")[0],
    "Array.join": text => [text, "c"].join(","),
    concat: text => "c" + text,
  };
  for (const [name, round] of Object.entries(rounds)) {
    let text = long();
    for (let i = 0; i < 50; i++) {
      text = round(text);
    }
    const steps = stepsOf({text}).filter(step => step.operation === name);
    assertEq(steps.length, ROUNDS, name);
    assertEq(steps.findIndex(step => step.repeats), ROUNDS - 1, name);
  }
}

// A split with a join replaces characters, so each separator is a step.
function escapersOfSplitAndJoin() {
  const replaceAll = (text, a, b) => text.split(a).join(b);
  const signs = Array.from("&<>\"'`=/+-;:!?");
  let escaped = input("x" + signs.join(""));
  let stripped = input("x" + signs.join(""));
  for (const sign of signs) {
    escaped = replaceAll(escaped, sign, `[${sign.charCodeAt(0)}]`);
    stripped = replaceAll(stripped, sign, "");
  }
  const operands = (texts, name) => stepsOf(texts).filter(
      step => step.operation === name).map(step => step.arguments[0]);
  assertEq(operands({text: escaped}, "Array.join").join(),
           signs.map(sign => `[${sign.charCodeAt(0)}]`).join(), "escaped");
  assertEq(operands({text: stripped}, "split").join(), signs.join(),
           "stripped");
  assertEq(stepsOf({text: escaped}).some(step => step.repeats), false);
}

// The same code before and after another step is no round of one loop.
function theOrderStaysTrue() {
  const escape = text => {
    let escaped = "";
    for (const character of text) {
      escaped += character;
    }
    return escaped;
  };
  const joins = Array(ROUNDS).fill("concat").join();
  const decoded = decodeURIComponent(escape(input("abcdefghijklmnop")));
  assertEq(namesOf({text: decoded}),
           `location.search,${joins},decodeURIComponent`);
  const text = escape(decoded);
  assertEq(namesOf({text}),
           `location.search,${joins},decodeURIComponent,${joins}`);
  assertEq(stepsOf({text}).filter(step => step.repeats).length, 2);
}

function everyRoundOfTheOthers() {
  const rounds = {
    encodeURIComponent: text => encodeURIComponent(text),
    decodeURIComponent: text => decodeURIComponent(text),
    toLowerCase: text => text.toLowerCase(),
    trim: text => text.trim(),
    replace: text => text.replace("<", "&lt;"),
    replaceAll: text => text.replaceAll("<", "&lt;"),
    normalize: text => text.normalize("NFD"),
  };
  for (const [name, round] of Object.entries(rounds)) {
    let text = input("<\u00e9A ");
    for (let i = 0; i < 2 * ROUNDS; i++) {
      text = round(text);
    }
    const steps = stepsOf({text}).filter(step => step.operation === name);
    assertEq(steps.length, 2 * ROUNDS, name);
    assertEq(steps.some(step => step.repeats), false, name);
  }
}

// A frame of wasm has no hash of its script. It took what lay on the stack.
function joinsInWasm() {
  const code = typeof wasmTextToBinary === "function" && wasmTextToBinary(`(module
    (func $concat (import "wasm:js-string" "concat")
      (param externref externref) (result (ref extern)))
    (func $between (import "m" "between") (param i32))
    (func (export "build") (param $s externref) (param $part externref)
                           (param $n i32) (result externref)
      (loop $next
        (call $between (local.get $n))
        (local.set $s (call $concat (local.get $s) (local.get $part)))
        (local.set $n (i32.sub (local.get $n) (i32.const 1)))
        (br_if $next (local.get $n)))
      (local.get $s)))`);
  if (!code || !WebAssembly.validate(code, {builtins: ["js-string"]})) {
    return;
  }
  const deep = n => n ? deep(n - 1) + n : 0;
  const {build} = new WebAssembly.Instance(
      new WebAssembly.Module(code, {builtins: ["js-string"]}),
      {m: {between: n => { deep(n * 7 % 40); }}}).exports;
  const joins = joinsOf({text: build(input("a"), "b", 200)});
  assertEq(new Set(joins.map(join => join.location.scripthash)).size, 1);
  assertEq(joins.length, ROUNDS);
}

// The search for the same step is short, so a long round is not found. The text
// comes in an object, since a call would be one more step of the round.
function longRounds() {
  for (const [steps, kept] of [[24, 24 * ROUNDS], [25, 25 * 12]]) {
    const round = new Function("o", "o.text = o.text + '.';\n".repeat(steps));
    const texts = {text: input("s")};
    for (let i = 0; i < 12; i++) {
      round(texts);
    }
    assertEq(joinsOf(texts).length, kept, `${steps} joins in a round`);
  }
}

function stepsAfterALoop() {
  let text = input("a");
  for (let i = 0; i < 100; i++) {
    text += "b";
  }
  assertEq(namesOf({text: encodeURIComponent(text).toUpperCase()}),
           namesOf({text}) + ",encodeURIComponent,toUpperCase");
}

// Texts share the nodes of their flows, so none may change under another text.
function othersKeepTheirFlow() {
  for (const rounds of [1, ROUNDS - 1, ROUNDS, ROUNDS + 1, 50]) {
    let text = input("a");
    let kept, taint, cloned, buffer;
    for (let i = 1; i <= 100; i++) {
      text += "b";
      if (i === rounds) {
        kept = [text];
        taint = JSON.stringify(text.taint);
        cloned = JSON.stringify(text.taint, withoutNumbers);
        buffer = serialize(text);
      }
    }
    assertEq(JSON.stringify(kept[0].taint), taint, `after ${rounds} rounds`);
    assertEq(JSON.stringify(deserialize(buffer).taint), cloned,
             `a clone after ${rounds} rounds`);
  }
}

// A text that is compiled as a literal takes its flow along.
function theFlowOfALiteral() {
  let text = input("a");
  for (let i = 0; i < 20; i++) {
    text += "b";
  }
  const repeats = texts => joinsOf(texts).map(join => join.repeats ?? false).join();
  assertEq(repeats({text: (0, eval)(JSON.stringify(text))}), repeats({text}));
}

joinsInALoop();
manyPieces();
everyMoveRepeats();
escapersOfSplitAndJoin();
theOrderStaysTrue();
everyRoundOfTheOthers();
joinsInWasm();
longRounds();
stepsAfterALoop();
othersKeepTheirFlow();
theFlowOfALiteral();

if (typeof reportCompare === "function")
  reportCompare(true, true);
