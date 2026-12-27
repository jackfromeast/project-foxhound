// |reftest| skip-if(!xulRuntime.shell) -- needs setInputObjectsEnabled
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The keys of an input object that an input wrote carry its taint. Those of an
// object that only holds an input as a value are words of the page.

const input = text => String.tainted(text, "location.search");
// Text of a source that is no input, as the page's own markup is.
const harmless = text => String.tainted(text, "element.attribute");

const WAYS = {
  keys: Object.keys,
  getOwnPropertyNames: Object.getOwnPropertyNames,
  ownKeys: Reflect.ownKeys,
  entries: object => Object.entries(object).map(([key]) => key),
  forIn: object => {
    const keys = [];
    for (const key in object) {
      keys.push(key);
    }
    return keys;
  },
};

// |ofPage| has the keys of the page in an object with a key of an input.
function assertKeys(object, isInput, what, ofPage = []) {
  assertEq(isInputObject(object), true, what);
  for (const [way, keysOf] of Object.entries(WAYS)) {
    const keys = keysOf(object);
    assertEq(keys.length > 0, true, what);
    for (const key of keys) {
      assertEq(key.taint.length > 0, isInput && !ofPage.includes(key),
               `${what}, ${way}: ${key}`);
    }
  }
}

function wordsOfThePage() {
  const link = {href: input("/x"), title: "t"};
  assertKeys(link, false, "a value in a literal");
  const props = {id: 1};
  props.href = input("/x");
  props["da" + "ta"] = input("/x");
  assertKeys(props, false, "a value that was set");
  assertKeys(Object.assign({}, link), false, "a copy");
  assertKeys({...link}, false, "a spread copy");
  assertKeys(deserialize(serialize(link)), false, "a clone of it");
  assertKeys(JSON.parse(JSON.stringify(link)), false, "a copy through JSON");
  assertKeys(Object.defineProperties({}, {a: {value: input("x"), enumerable: true}}),
             false, "a defined value");
  const data = JSON.parse('{"a":{"b":1},"c":["' + input("canary") + '"],"d\\n":{"e":2}}');
  assertKeys(data, false, "a value in a JSON text");
  assertKeys(data.a, false, "an object before it");
  assertKeys(data["d\n"], false, "an object after it");
  const state = JSON.parse(harmless('{"a":{"b\\n":1},"c":"') + input("canary") +
    harmless('","d":{}}'));
  assertKeys(state, false, "a value in a JSON text of the page's markup");
  assertKeys(state.a, false, "an escaped name of such a text");
  const map = new Map([["home", input("/x")]]);
  assertEq(isInputObject(map), true);
  assertEq([...map.keys(), ...new Map(map).keys()].some(k => k.taint.length > 0),
           false, "a value in a Map");
}

function namesOfAnInput() {
  const query = Object.fromEntries([[input("view"), input("grid")]]);
  assertKeys(query, true, "a parsed query");
  assertKeys({[input("view")]: 1}, true, "a computed name");
  assertKeys({page: 1, ...query}, true, "its names beside others", ["page"]);
  assertKeys(Object.assign({href: input("/x")}, query), true, "both", ["href"]);
  const later = {href: input("/x")};
  later[input("view")] = 1;
  assertKeys(later, true, "a name after a value", ["href"]);
  assertKeys(deserialize(serialize(query)), true, "a clone");
  assertKeys(JSON.parse(JSON.stringify(query)), true, "a query through JSON");
  assertKeys(JSON.parse(input('{"a":1}')), true, "a JSON text");
  const partly = JSON.parse('{"a":{"' + input("fx") + '":1},"b\\n":2}');
  assertKeys(partly.a, true, "a name in a JSON text");
  assertKeys(JSON.parse('{"' + input("f\\n") + '":1}'), true, "an escaped name");
  assertKeys(JSON.parse(harmless('{"') + input("fx") + harmless('":1}')), true,
             "a name in a JSON text of the page's markup");
  for (const kept of [new Map([[input("view"), 1]]), new Set([input("view")])]) {
    assertEq([...kept.keys()][0].taint.length > 0, true, "a Map and a Set");
    assertEq([...new kept.constructor(kept).keys()][0].taint.length > 0, true,
             "a copy of them");
  }
}

// An object of the page in front of one of an attacker hides none of its names.
function namesOfAPrototype() {
  const query = () => Object.fromEntries([[input("view"), 1]]);
  const later = Object.create(query());
  later.href = input("/x");
  function Page() { this.href = input("/x"); }
  Page.prototype = query();
  for (const object of [
    later,
    Object.setPrototypeOf({href: input("/x")}, query()),
    {__proto__: query(), href: input("/x")},
    new Page(),
    Object.create(Object.setPrototypeOf({href: input("/x")}, query())),
    new Proxy(new Page(), {}),
  ]) {
    const last = WAYS.forIn(object).at(-1);
    assertEq(last, "view");
    assertEq(last.taint.length > 0, true, "a name of a prototype");
  }
  const page = Object.setPrototypeOf({href: input("/x")}, {title: input("t")});
  assertEq(WAYS.forIn(page).join(), "href,title");
  assertKeys(page, false, "a prototype that only holds a value");
}

// A name carries the source of a name, whatever values the object holds.
function sourcesOfNames() {
  const name = input("view");
  for (const source of ["window.name", "localStorage.getItem"]) {
    const value = String.tainted("text", source);
    const later = {a: value};
    later[name] = 1;
    const before = {[name]: 1};
    before.a = value;
    const map = new Map([["a", value]]);
    map.set(name, 1);
    for (const [what, names] of Object.entries({
      "a name after a value": Object.keys(later),
      "a name before it": Object.keys(before),
      "Object.assign": Object.keys(Object.assign({a: value}, {[name]: 1})),
      "a spread": Object.keys({a: value, ...{[name]: 1}}),
      "JSON": Object.keys(JSON.parse('{"a":"' + value + '","' + name + '":1}')),
      "a Map": [...map.keys()],
      "a new Map": [...new Map([["a", value], [name, 1]]).keys()],
    })) {
      const view = names.find(text => text === "view");
      const sources = view.taint.flatMap(({flow}) => flow)
        .filter(step => step.source).map(step => step.operation);
      assertEq(sources.join(), "location.search", `${what}, ${source}`);
    }
  }
}

setInputObjectsEnabled(true);
try {
  for (let i = 0; i < 300; i++) {
    wordsOfThePage();
    namesOfAnInput();
    namesOfAPrototype();
    sourcesOfNames();
    if (i % 20 === 0) {
      // A zone holds 4096 input objects, and a round makes about 140.
      gc();
    }
  }
} finally {
  setInputObjectsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
