// |reftest| shell-option(--asmjs) skip-if(!xulRuntime.shell) -- needs shell-options
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The directives of asm.js mean the same in tainted code. "use strict" in a
// module or in one of its functions makes it plain code.

const CODES = [
  `(function () { "use asm"; function f() {} return f; })`,
  `(function () { "use asm"; "another"; function f() { "another"; } return f; })`,
  `(function () { "use asm"; "use strict"; function f() {} return f; })`,
  `(function () { "use strict"; "use asm"; function f() {} return f; })`,
  `(function () { "use asm"; function f() { "use strict"; } return f; })`,
];

const compile = code => (0, eval)(code);

for (const code of CODES) {
  assertEq(isAsmJSModule(compile(String.tainted(code))), isAsmJSModule(compile(code)), code);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
