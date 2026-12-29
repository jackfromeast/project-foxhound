// |reftest| skip-if(!xulRuntime.shell||!('oomTest'in(this))) -- needs oomTest
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The texts of tainted code that the parser compares by identity get an atom of
// their own, for which the memory can run out. The compile fails then.

const CODES = [
  `"a directive"; 1`,
  `1; "a statement"`,
  `({"a property": 1})`,
  `({})["a member"]`,
  `(function () { "use asm"; "a directive"; function f() { "a directive"; } return f; })`,
];
for (const code of CODES) {
  oomTest(() => (0, eval)(String.tainted(code, "location.hash")));
}

const MODULES = [
  `import a from "a module" with {"type": "json"};`,
  `const a = 1; export {a as "a name"};`,
];
for (const code of MODULES) {
  oomTest(() => parseModule(code.replace(/"[^"]*"/g, (text) => `"${String.tainted(text.slice(1, -1), "location.hash")}"`)));
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
