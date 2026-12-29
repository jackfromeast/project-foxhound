// |reftest| skip-if(!xulRuntime.shell) -- needs countTaintNodes
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A page writes its state as JSON into a store and reads it again, many times.
// The rounds of a flow are the same, so it does not get longer without an end. It
// always ends with the step that the text took last.

// So many steps are never in a flow of these.
const MOST = 64;
const input = (text, source = "location.search") => String.tainted(text, source);
const stepsOf = (text, at = 0) =>
    text.taint[at].flow.filter(step => step.operation !== "function");
/** The steps of the range that came from |source|. */
const stepsFrom = (text, source) => stepsOf(text,
    text.taint.findIndex(({flow}) => flow.at(-1).operation === source));

const ROUND = ["JSON.stringify", "JSON.parse", "localStorage.getItem"];
const inOrder = first => [...ROUND, ...ROUND].slice(first, first + ROUND.length);

/** The text in the store, after |count| rounds in which |change| gives the next object. */
function store(object, count, change = value => value) {
  let text = JSON.stringify(object);
  for (let i = 0; i < count; i++) {
    // No call in between that would be a step too.
    text = JSON.stringify(change(JSON.parse(String.tainted(text, "localStorage.getItem"))));
  }
  return text;
}

function valuesAndNames() {
  const object = {own: input("a value"), [input("name", "location.hash")]: 1};
  for (const source of ["location.search", "location.hash"]) {
    assertEq(stepsFrom(store(object, 2), source).map(step => step.operation).join(" < "),
             [...ROUND, ...ROUND, "JSON.stringify", source].join(" < "));
    const text = store(object, 50);
    assertEq(text, '{"own":"a value","name":1}');
    const steps = stepsFrom(text, source);
    assertEq(steps.length < MOST, true, source);
    assertEq(steps.some(step => step.gap), true, source);
  }
}

// What a sink is told ends with what was done last, in whichever round.
function theOrderStaysTrue() {
  const object = {own: input("a value")};
  for (let count = 1; count < 40; count++) {
    const text = store(object, count);
    const read = String.tainted(text, "localStorage.getItem");
    const value = JSON.parse(read).own;
    for (const [first, made] of [text, value, read].entries()) {
      const steps = stepsFrom(made, "location.search");
      assertEq(steps.slice(0, ROUND.length).map(step => step.operation).join(),
               inOrder(first).join(), `${count} rounds`);
    }
  }
}

// Each round of a few stays, and so does each quoting.
function otherStepsStay() {
  const count = name => (text, at = 0) =>
      stepsOf(text, at).filter(step => step.operation === name).length;
  const trimmed = store({own: input(" a ")}, 8, ({own}) => ({own: own.trim() + " "}));
  assertEq(count("trim")(trimmed), 8);
  assertEq(count("JSON.parse")(trimmed), 8);

  let quoted = input('"');
  for (let i = 0; i < 8; i++) {
    quoted = JSON.stringify(quoted);
  }
  assertEq(count("JSON.stringify")(quoted), 8);
  for (let i = 0; i < 8; i++) {
    quoted = JSON.parse(quoted);
  }
  assertEq(quoted, '"');
  assertEq(count("JSON.parse")(quoted), 8);
}

// A list that grows in front moves each item to another path in each round.
function listThatGrows() {
  let text = "[]";
  for (let i = 0; i < 40; i++) {
    text = JSON.stringify([{item: input("i")}, ...JSON.parse(text)]);
  }
  assertEq(text.taint.length, 40);
  for (let at = 0; at < 40; at++) {
    // JSON.parse has the path as its operand, which is no part of the step.
    const {length} = stepsOf(text, at);
    assertEq(at < 15 ? length === 2 * at + 2 : length < MOST, true, `item ${at}: ${length} steps`);
  }
}

// The names of one input share their flow in a text and after each of its steps.
function oneFlowForTheNames() {
  const row = () => Object.fromEntries(
      Object.keys(JSON.parse(input('{"a":1,"b":2,"c":3,"d":4}'))).map(name => [name, 1]));
  const {nodes} = countTaintNodes(store([row()], 10));
  const text = store(Array(50).fill(row()), 10);
  const ranges = text.taint;
  assertEq(new Set(ranges.map(({flow}) => flow)).size < ranges.length / 10, true);
  assertEq(countTaintNodes(text).nodes < 3 * nodes, true);
}

setInputObjectsEnabled(true);
valuesAndNames();
theOrderStaysTrue();
otherStepsStay();
listThatGrows();
oneFlowForTheNames();

if (typeof reportCompare === "function")
  reportCompare(true, true);
