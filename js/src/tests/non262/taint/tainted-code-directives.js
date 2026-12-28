/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Code means the same whether or not its text is tainted. The parser compares
// directives and names by the identity of their atoms, and a tainted literal
// has an atom of its own.

const CODES = [
  // Directives.
  `"use strict"; (function () { return this; })() === undefined`,
  `(function () { "use strict"; return this; })() === undefined`,
  `(() => { "use strict"; return (function () { return this; })(); })() === undefined`,
  `({m() { "use strict"; return this; }}).m.call(1) === 1`,
  `new Function("a", "'use strict'; return this")() === undefined`,
  `function lazy(a) { "use strict"; a = 2; return arguments[0]; } lazy(1)`,
  `function outer() { return function g() { "use strict"; return function h() { return typeof this; }; }; }
   outer()()()`,
  `(function () { "use strict"; { function f() {} } return typeof f; })()`,
  `"use strict"; 010`,
  `"use strict"; "\\010"`,
  `"\\010"; "use strict"; 1`,
  `(function (a, a) { "use strict"; })`,
  `(function (eval) { "use strict"; })`,
  `(function (a = 1) { "use strict"; })`,
  `(function () { "use strict"; arguments = 1; })`,
  `(function () { "use strict"; with ({}) {} })`,
  `(function () { "use\\x20strict"; return this === undefined; })()`,
  `(function () { ("use strict"); return this === undefined; })()`,
  `(function () { "use asm"; return 1; })()`,

  // The prototype of an object literal.
  `({"__proto__": null}) instanceof Object`,
  `({"__proto__": {q: 1}}).q`,
  `JSON.stringify({"__proto__": {a: 1}, "b": 2})`,
  `({"__proto__": null, "__proto__": null})`,
  `({__proto__: null, "__proto__": null})`,
  `typeof ({"__proto__"() {}}).__proto__`,
  `Object.getPrototypeOf({"__proto__"() {}, "__proto__": null})`,
  `(({"__proto__": a}) => a === Object.prototype)({})`,
  `var a; ({"__proto__": a} = {}); a === Object.prototype`,

  // The members of a class.
  `new (class { "constructor"() { this.a = 1; } })().a`,
  `(class { "constructor"() {} constructor() {} })`,
  `(class { "constructor"() {} "constructor"() {} })`,
  `(class { get "constructor"() {} })`,
  `(class { *"constructor"() {} })`,
  `(class { async "constructor"() {} })`,
  `(class { "constructor" = 1 })`,
  `(class { static "constructor" = 1 })`,
  `(class { static "constructor"() { return 1; } }).constructor()`,
  `(class { static "prototype"() {} })`,
  `(class { static "prototype" = 1 })`,
  `(class { static "name" = 1 }).name`,
  `(class { static "name"() {} }).name.name`,
  `(class { "x"() { return 1; } x() { return 2; } }).prototype.x()`,

  // The same name twice, for a tiny atom, a well-known one and neither.
  ...["x", "ab", "length", "name", "direction", "neither"].flatMap(name => [
    `JSON.stringify({${name}: 1, "${name}": 2})`,
    `JSON.stringify({"${name}": 1, ${name}: 2})`,
    `var o = {${name}: 1, "${name}": 2}; delete o.${name}; Object.keys(o).length`,
    `var {${name}: a, "${name}": b, ...rest} = {${name}: 1, z: 2}; JSON.stringify([a, b, rest])`,
    `(function () { return {${name}: 1, "${name}": 2}; })().${name}`,
    `({"${name}": function () {}}).${name}.name`,
    `({get "${name}"() { return 1; }}).${name}`,
  ]),
  `JSON.stringify({"0": 1, 0: 2, "Infinity": 3, 1e999: 4})`,
];

const wholly = code => String.tainted(code);
const words = code => code.replace(/(["'])(.*?)\1/g,
  (_, quote, word) => quote + (word && String.tainted(word)) + quote);

function outcome(code) {
  try {
    return String((0, eval)(code));
  } catch (e) {
    return String(e);
  }
}

for (const code of CODES) {
  assertEq(outcome(wholly(code)), outcome(code), code);
  assertEq(outcome(words(code)), outcome(code), code);
}

// A literal that is a value keeps its taint, whatever it says and also when the
// same code has it as a name.
for (const word of ["use strict", "__proto__", "constructor", "prototype", "length", "x"]) {
  assertTainted((0, eval)(String.tainted(`("${word}")`)));
  assertTainted((0, eval)(String.tainted(`["a", "${word}"]`))[1]);
  assertTainted((0, eval)(String.tainted(`({"${word}": 1, value: "${word}"})`)).value);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
