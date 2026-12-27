// |reftest| fails -- the parser compares atoms by identity, and a tainted literal gets an atom of its own (ParserAtomsTable::internChar16)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Code means the same whether or not its text is tainted. The parser knows
// "use strict", "__proto__", "constructor" and "prototype" by their well-known
// atoms, so a tainted one has no effect.

const CODES = [
  `"use strict"; (function () { return this; })() === undefined`,
  `(function () { "use strict"; return this; })() === undefined`,
  `function lazy(a) { "use strict"; a = 2; return arguments[0]; } lazy(1)`,
  `"use strict"; 010`,
  `({"__proto__": null}) instanceof Object`,
  `JSON.stringify({"__proto__": {a: 1}, "b": 2})`,
  `new (class { "constructor"() { this.a = 1; } })().a`,
  `(class { get "constructor"() {} })`,
  `(class { static "prototype"() {} })`,
];

function outcome(code) {
  try {
    return String((0, eval)(code));
  } catch (e) {
    return String(e);
  }
}

const wrong = CODES.filter(code => outcome(String.tainted(code)) !== outcome(code));
assertEq(wrong.join("\n"), "");

if (typeof reportCompare === "function")
  reportCompare(true, true);
