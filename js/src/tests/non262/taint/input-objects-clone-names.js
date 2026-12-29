// |reftest| skip-if(!xulRuntime.shell) -- needs setInputObjectsEnabled and serialize
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// In a clone each name of an object, key of a Map and item of a Set tells the
// input that wrote it, as in the object itself, and those of the page tell none.

const path = String.tainted("/item", "location.pathname");
const query = String.tainted("?q=1", "location.search");
const hash = String.tainted("#part", "location.hash");
const cookie = String.tainted("sid", "document.cookie");
const stored = String.tainted("text", "localStorage.getItem");

const SCOPES = ["SameProcess", "DifferentProcess", "DifferentProcessForIndexedDB"];

const cloneOf = (value, scope) =>
  deserialize(serialize(value, [], {scope}), {scope});

const partsOf = text => text.taint.map(({begin, end, flow}) =>
  `${text.slice(begin, end)}: ${flow.at(-1).operation}`).join(", ");
const namesOf = object =>
  (object instanceof Map || object instanceof Set ? [...object.keys()]
                                                  : Object.keys(object))
    .map(partsOf).join(" | ");

function namesOfAClone() {
  const names = ["own", path, "x" + query + hash, "other", hash, cookie,
                 String.tainted("7", "location.search")];
  for (const scope of SCOPES) {
    for (const [what, object] of Object.entries({
      "one input": {[query]: 1},
      "a value of another": {a: stored, [query]: 1},
      "an object": Object.fromEntries(names.map(name => [name, 1])),
      "a Map": new Map(names.map(name => [name, 1])),
      "a Set": new Set(names),
      "a Map with other keys": new Map([[7, 1], [path, {own: 1}], [null, 2]].slice(1, 2)),
    })) {
      const wanted = namesOf(object);
      const clone = cloneOf(object, scope);
      assertEq(namesOf(clone), wanted, `${what}, ${scope}`);
      assertEq(namesOf(cloneOf(clone, scope)), wanted, `twice, ${what}, ${scope}`);
      const [first, , second, {inner}] =
        cloneOf([object, {own: {a: 1}}, object, {inner: {last: 1, object}}], scope);
      assertEq(first, second);
      assertEq(namesOf(first), wanted, `in a list, ${what}, ${scope}`);
      assertEq(namesOf(inner), " | ", `${what}, ${scope}`);
      assertEq(inner.object, first);
      // The clone goes on like the object.
      if (!(clone instanceof Map) && !(clone instanceof Set)) {
        clone.later = 1;
        clone[hash + "2"] = 1;
        assertEq(namesOf(clone), `${wanted} |  | #part: location.hash`);
      }
    }
    // An array of the page beside it, and an object of another window.
    const other = newGlobal({newCompartment: true});
    other.path = path;
    other.query = query;
    assertEq(namesOf(cloneOf(other.eval("({own: 1, [path]: 1, [query]: 1})"), scope)),
             " | /item: location.pathname | ?q=1: location.search", scope);
  }
}

// An input wrote each name of this object. The storage keeps the names that the
// object has, and the others say so for later ones.
function objectsOfAnInput() {
  const text = String.tainted('{"a":1,"b":{}}', "location.search");
  for (const scope of SCOPES) {
    const object = JSON.parse(text);
    object.a = stored;
    object[path] = 1;
    const clone = cloneOf(object, scope);
    const wanted = "a: location.search | b: location.search | /item: location.pathname";
    assertEq(namesOf(object), wanted);
    assertEq(namesOf(clone), wanted, scope);
    clone.later = 1;
    assertEq(namesOf(clone), wanted +
      (scope === "DifferentProcessForIndexedDB" ? " | " : " | later: location.search"));
    assertEq(isInputObject(clone.b), scope !== "DifferentProcessForIndexedDB");
  }
}

// Names without a mark cost nothing in the buffer.
function namesOfThePage() {
  for (const scope of SCOPES) {
    const size = value => serialize(value, [], {scope}).arraybuffer.byteLength;
    const page = {own: 1, other: {deep: [1]}, map: new Map([["a", 1]])};
    const before = size(page);
    assertEq(size([{[query]: 1}, page]) - size([{[query]: 1}, {}]),
             before - size({}), scope);
  }
}

setInputObjectsEnabled(true);
try {
  namesOfAClone();
  objectsOfAnInput();
  namesOfThePage();
} finally {
  setInputObjectsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
