// |reftest| skip-if(!xulRuntime.shell) -- needs countTaintNodes
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Of an operation that only moves text and runs again and again at one place,
// a flow keeps three rounds, and the third one says that it repeats. Every
// other operation has a node for each round.

const input = text => String.tainted(text, "location.search");
// Without the nodes of the calls of this test.
const stepsOf = (text, range = 0) => text.taint[range].flow.filter(
    node => node.operation !== "function").reverse();
const names = text => stepsOf(text).map(node => node.operation).join();

function joinsInALoop() {
  let text = input("a");
  for (let i = 0; i < 4000; i++) {
    text += "b" + i;
  }
  const [source, ...joins] = stepsOf(text);
  assertEq(source.operation, "location.search");
  // Compiled code can name another place for a join than the interpreter.
  assertEq(joins.length < 3 * 5, true, `${joins.length} joins`);
  assertEq(joins.every(node => node.operation === "concat"), true);
  assertEq(joins.map(node => node.repeats ?? false).slice(0, 3).join(),
           "false,false,true");
  assertEq(joins[0].arguments.slice(0, 2).join(), "a,b0", "the first round");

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

function joinsOfOneLine() {
  const end = "<b>";
  const text = "<a>" + input("x") + "</a>" + end;
  assertEq(names(text), "location.search,concat,concat,concat");
  assertEq(stepsOf(text).some(node => node.repeats), false);
  const both = input("l") + input("r");
  assertEq([0, 1].map(range => stepsOf(both, range).at(-1).arguments.at(-1))
               .join(), "tainted:LR:L,tainted:LR:R");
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
  for (const [name, step] of Object.entries(rounds)) {
    let text = input("<\u00e9A ");
    for (let i = 0; i < 5; i++) {
      text = step(text);
    }
    const nodes = stepsOf(text).filter(node => node.operation === name);
    assertEq(nodes.length, 5, name);
    assertEq(nodes.some(node => node.repeats), false, name);
  }
}

function stepsAfterALoop() {
  let text = input("a");
  for (let i = 0; i < 100; i++) {
    text += "b";
  }
  assertEq(names(encodeURIComponent(text).toUpperCase()),
           names(text) + ",encodeURIComponent,toUpperCase");
}

// Texts share the nodes of their flows, so none may change under another text.
function othersKeepTheirFlow() {
  for (const rounds of [1, 2, 3, 4, 50]) {
    let text = input("a");
    let kept, taint, buffer;
    for (let i = 1; i <= 100; i++) {
      text += "b";
      if (i === rounds) {
        kept = [text];
        taint = JSON.stringify(text.taint);
        buffer = serialize(text);
      }
    }
    assertEq(JSON.stringify(kept[0].taint), taint, `after ${rounds} rounds`);
    assertEq(JSON.stringify(deserialize(buffer).taint), taint,
             `a clone after ${rounds} rounds`);
  }
}

joinsInALoop();
manyPieces();
joinsOfOneLine();
everyRoundOfTheOthers();
stepsAfterALoop();
othersKeepTheirFlow();

if (typeof reportCompare === "function")
  reportCompare(true, true);
