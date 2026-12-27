// |reftest| skip-if(!xulRuntime.shell) shell-option(--no-blinterp) -- compiled code notes no calls
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The place of a `function` step is that of the caller, so different functions
// can have one place. A flow keeps each of them, and of one function that is
// called again and again four steps, the fourth with `repeats`.

const input = text => String.tainted(text, "location.search");
const callsOf = ({text}) => text.taint[0].flow.toReversed().filter(
    step => step.operation === "function");

function differentFunctionsOfOnePlace() {
  const names = Array.from({length: 12}, (_, i) => `step${i}`);
  const functions = names.map(
      name => ({[name](text) { return text; }})[name]);
  let text = input("a");
  for (const step of functions) {
    text = step(text);
  }
  const calls = callsOf({text});
  assertEq(calls.map(call => call.arguments[0]).join(), names.join());
  assertEq(new Set(calls.map(call => call.location.pos)).size, 1, "one place");
  assertEq(calls.some(call => call.repeats), false);
}

function oneFunctionInALoop() {
  const same = text => text;
  let text = input("a");
  for (let i = 0; i < 50; i++) {
    text = same(text);
  }
  const calls = callsOf({text});
  assertEq(calls.length, 4);
  assertEq(calls.findIndex(call => call.repeats), 3);
}

differentFunctionsOfOnePlace();
oneFunctionInALoop();

if (typeof reportCompare === "function")
  reportCompare(true, true);
