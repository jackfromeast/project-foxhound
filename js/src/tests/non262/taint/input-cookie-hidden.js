// |reftest| skip-if(!xulRuntime.shell) -- needs setInputObjectsEnabled
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// No record shows what came out of a cookie. A number of a cookie carries no
// taint, so its object remembers the cookie, and JSON.stringify marks it again.

const input = text => String.tainted(text, "location.search");
const cookie = text => String.tainted(text, "document.cookie");
const NUMBER = "73194628";

const isOfCookie = flow => flow.some(step => step.operation === "document.cookie");

function assertMarked(text, what) {
  for (const piece of [NUMBER, "true"]) {
    const at = text.indexOf(piece);
    assertEq(at >= 0, true, what);
    assertEq(text.taint.some(({begin, end, flow}) =>
      begin <= at && end >= at + piece.length && isOfCookie(flow)), true,
             `${what}: ${piece} in ${text}`);
  }
}

const again = object => JSON.parse(JSON.stringify(object));

function numbersInJSON() {
  const parsed = () => JSON.parse(`{"n":${cookie(NUMBER)},"on":true}`);
  const value = {...parsed(), q: input("x")};
  const name = Object.assign({[input("view")]: 1}, parsed());
  const later = parsed();
  later[input("view")] = 1;
  const list = JSON.parse(`{"q":"${input("x")}","list":[[${cookie(NUMBER)}],true]}`);
  for (const [what, object] of Object.entries({
    "a number alone": parsed(), "beside a value": value, "beside a name": name,
    "before a name": later, "in a list": list, "in a clone":
      deserialize(serialize(value)), "in a clone with a name":
      deserialize(serialize(name)),
  })) {
    assertMarked(JSON.stringify(object), what);
    assertMarked(JSON.stringify(again(again(object))), what + ", copied twice");
    assertMarked(JSON.stringify(object, null, 2), what + ", with an indent");
    assertMarked(JSON.stringify(object, (_, v) => v), what + ", replaced");
    assertMarked(JSON.stringify({deep: [{object}]}), what + ", inside of others");
  }
  // Something else in its place counts as of the cookie, which hides too much
  // and not too little.
  const overwritten = {c: cookie("text"), q: input("x")};
  overwritten.c = Number(NUMBER);
  overwritten.on = true;
  assertMarked(JSON.stringify(overwritten), "a number in place of the cookie");

  // The names of the page stay its own, and so do its numbers.
  for (const key of Object.keys(again(value))) {
    assertEq(key.taint.length, 0, key);
  }
  const page = JSON.stringify({n: 5, q: input("x"), on: true, more: [6]});
  assertEq(page.taint.map(({begin, end}) => page.slice(begin, end)).join(), "x");
  const both = JSON.stringify([value, {n: 5}]);
  assertEq(both.taint.some(({end}) => end > both.lastIndexOf("{")), false,
           "an object behind that of the cookie");
}

setInputObjectsEnabled(true);
try {
  numbersInJSON();
} finally {
  setInputObjectsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
