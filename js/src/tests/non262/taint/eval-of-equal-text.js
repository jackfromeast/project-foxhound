/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A function that evaluates the same characters again uses the code that it
// compiled before. The literals have the taint of the text that they are from
// all the same, whichever came first.

const marks = ({taint}) => taint.map(({begin, end, flow}) =>
    `${begin}-${end} ${flow.at(-1).operation}`).join() || "none";
const hash = (text) => String.tainted(text, "location.hash");
const name = (text) => String.tainted(text, "window.name");

const CODE = `"homepage"`;
const TEXTS = {
  "none": CODE,
  "0-8 location.hash": hash(CODE),
  "0-8 window.name": name(CODE),
  "4-8 location.hash": `"home${hash("page")}"`,
};
for (const order of [Object.keys(TEXTS), Object.keys(TEXTS).reverse()]) {
  const evaluate = new Function("code", "return eval(code)");
  for (let round = 0; round < 3; round++) {
    for (const expected of order) {
      assertEq(marks(evaluate(TEXTS[expected])), expected, `round ${round}`);
    }
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
