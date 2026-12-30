// |reftest| skip-if(!xulRuntime.shell)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Each step of a flow has a number, by which one can tell what ran first, also
// between the flows of two texts.

// The texts come in an object, since a call that gets a text adds a step to it.
const stepsOf = ({text}) => text.taint[0].flow.slice().reverse();
const newestOf = ({text}) => text.taint[0].flow[0];
const input = text => String.tainted(text, "location.hash");

function assertRising(numbers, message) {
  numbers.forEach((number, i) => {
    assertEq(number > (numbers[i - 1] ?? 0), true, `${message}: ${numbers.join()}`);
  });
}

{
  const text = input(" One,Two ").trim().toLowerCase().split(",")[1].slice(1);
  const steps = stepsOf({text});
  assertEq(steps.length >= 5, true, steps.map(({operation}) => operation).join());
  assertRising(steps.map(({seq}) => seq), "the steps of a flow");
}

{
  const [first, second] = [input("first"), input("second")];
  const cut = (own = second) => own.slice(1);
  const numbers = [];
  for (let i = 0; i < 5000; i++) {
    numbers.push(newestOf({text: cut()}).seq, newestOf({text: first.slice(1)}).seq);
  }
  assertRising(numbers, "steps of two texts in turn, also in compiled code");
}

// One join is one step, though its ranges say on which side they stood.
{
  const both = input("left") + input("right");
  const [left, right] = both.taint.map(({flow}) => flow[0]);
  assertEq(left.arguments.at(-1), "tainted:LR:L");
  assertEq(right.arguments.at(-1), "tainted:LR:R");
  assertEq(left.seq, right.seq, "both sides of a join");
}

// A step that stands for further rounds has the number of one that is kept.
{
  let text = input("a");
  for (let i = 0; i < 100; i++) {
    text += "b";
  }
  const steps = stepsOf({text});
  assertEq(steps.at(-1).repeats, true);
  assertRising(steps.map(({seq}) => seq), "a loop");
}

// The last round of a longer loop is told by a step of one before it.
{
  let text = input("a");
  for (let i = 0; i < 300; i++) {
    text = escape(text);
  }
  const newest = newestOf({text});
  assertEq(newest.gap, true);
  assertEq(newest.seq < newestOf({text: input("b")}).seq - 200, true, "it ran at the earliest then");
}

// Optimised code does not move what changes a text in front of the tests in a loop,
// while tests have records.
{
  setInputComparisonsEnabled(true);
  const build = (name, list) => {
    let first;
    for (let i = 0; i < list.length; i++) {
      const own = list[i] === name;
      const tested = list[i].slice(1);  // Its number stands for that of the test.
      const steps = {join: "https://" + name + "/x.js", lower: name.toLowerCase(), upper: name.toUpperCase(), big: name.big()};
      first ??= {tested, steps, own};
    }
    return first;
  };
  const list = Array.from({length: 60}, (_, i) => input(`Host${i}`));
  for (let i = 0; i < 1500; i++) {
    const {tested, steps} = build(input(`Name${i}`), list);
    const test = newestOf({text: tested}).seq;
    for (const [name, text] of Object.entries(steps)) {
      if (stepsOf({text}).some(({operation, seq}) => seq < test && !["location.hash", "function"].includes(operation))) {
        throw new Error(`call ${i}: ${name} ran in front of the test`);
      }
    }
  }
  setInputComparisonsEnabled(false);
}

// What code writes to a flow ran nobody knows when.
{
  const text = input("text").slice(1);
  const copy = "own own".slice(4);
  copy.taint = [{begin: 0, end: 3, flow: text.taint[0].flow}];
  assertEq(stepsOf({text: copy}).map(({operation}) => operation).join(), "location.hash,slice");
  assertEq(stepsOf({text: copy}).some(step => "seq" in step), false, "written steps");
}

// What was written down can be of another process or of a run before.
for (const scope of ["SameProcess", "DifferentProcess"]) {
  const copy = deserialize(serialize(input("text").slice(1), [], {scope}), {scope});
  const steps = stepsOf({text: copy});
  assertEq(steps.length, 2);
  assertEq(steps.some(step => "seq" in step), false, `${scope}: a clone says no number`);
  assertEq(newestOf({text: copy.slice(1)}).seq > 0, true, `${scope}: what runs now has one`);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
