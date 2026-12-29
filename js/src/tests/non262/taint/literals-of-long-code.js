// |reftest| skip-if(!xulRuntime.shell) -- needs inIon and the reports of the shell
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The literals of code that is compiled at once have the taint of their
// characters, however long the code and whatever its source is. Pages read the
// answer of a server with eval and Function.
//
// Later functions and optimized code keep only the taint of an attacker's value.
// A range of more than 10,000 characters is code and no value, such as the script
// that a page keeps in its storage. The sink that compiles it reports all of it.

// Some settings of the shell optimize a function at its first call.
setJitCompilerOption("ion.warmup.trigger", 1000);

const LIMIT = 10000;
const marks = ({taint}) => taint.map(({begin, end, flow}) =>
    `${begin}-${end} ${flow.at(-1).operation}`).join() || "none";
const padded = (code, length) => " ".repeat(length - code.length) + code;

const reports = [];
globalThis.dispatchEvent = ({info}) => reports.push(info);

const SOURCES = ["localStorage.getItem", "location.hash", "fetch.text()"];
const LENGTHS = [100, LIMIT, LIMIT + 1, 5 * LIMIT];

const AT_ONCE = {
  "eval": (text) => (0, eval)(text(`0, ["fxvalue"][0]`)),
  "eval of an object": (text) => (0, eval)(`(${text(`{"key": "fxvalue"}`)})`).key,
  "eval of an object that is no JSON": (text) => (0, eval)(`(${text(`{key: 'fxvalue'}`)})`).key,
  "Function": (text) => new Function(`return ${text(`{key: "fxvalue"}`)}`)().key,
  "a function that runs at once": (text) => (0, eval)(text(`(function () { return "fxvalue"; })()`)),
  "a template": (text) => (0, eval)(text("`fxvalue`")),
  "the raw text of a template": (text) => (0, eval)(text("String.raw`fxvalue`")),
};
const LATER = {
  "a function": (text) => (0, eval)(text(`(() => () => "fxvalue")()()`)),
  "a function of Function": (text) => new Function(text(`function later() { return "fxvalue"; } return later()`))(),
  "the raw text of a template": (text) => (0, eval)(text("(() => () => String.raw`fxvalue`)()()")),
};
for (const source of SOURCES) {
  for (const length of LENGTHS) {
    const text = (code) => String.tainted(padded(code, length), source);
    const checkAll = (kinds, expected) => {
      for (const [name, value] of Object.entries(kinds)) {
        reports.length = 0;
        const result = value(text);
        assertEq(result, "fxvalue", name);
        assertEq(marks(result), expected, `${name}, ${length} from ${source}`);
        assertEq(reports.length, 1, name);
        const [range] = reports[0].str.taint;
        assertEq(range.end - range.begin, length, `${name}, the report`);
      }
    };
    checkAll(AT_ONCE, `0-7 ${source}`);
    checkAll(LATER, length > LIMIT || source === "fetch.text()" ? "none" : `0-7 ${source}`);

    // Compiled at once, and optimized after that.
    const hot = (0, eval)(text(`(function (isOptimized) { return ["fxvalue", isOptimized() === true]; })`));
    let last = hot(inIon);
    assertEq(marks(last[0]), `0-7 ${source}`);
    for (let i = 0; i < 6000; i++) {
      last = hot(inIon);
    }
    // Some settings of the shell have no optimizing compiler.
    if (last[1]) {
      assertEq(marks(last[0]), length > LIMIT || source === "fetch.text()" ? "none" : `0-7 ${source}`,
               `optimized, ${length} from ${source}`);
    }
  }
}

// A value in long code is one all the same, also between two ranges that are code.
const hash = String.tainted("fxvalue", "location.hash");
const later = (first, second) => `(() => () => ["fxvalue", "${first}"])()()${second}`;
assertEq((0, eval)(padded(later(hash, ""), 5 * LIMIT)).map(marks).join(), "none,0-7 location.hash");
const [head, tail] = later("#", " ".repeat(LIMIT)).split("#");
const between = String.tainted(padded(head, LIMIT + 1), "localStorage.getItem") + hash +
    String.tainted(tail, "localStorage.getItem");
assertEq((0, eval)(between).map(marks).join(), "none,0-7 location.hash");

if (typeof reportCompare === "function")
  reportCompare(true, true);
