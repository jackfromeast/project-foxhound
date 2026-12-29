/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Every trap that is asked for a name gets the tainted text that the page used,
// and never the taint of another operation. proxy-get-trap.js has more of get.

const NAME_TRAPS = ["get", "has", "set", "deleteProperty", "defineProperty",
                    "getOwnPropertyDescriptor"];

// A proxy whose traps note what they are asked for, and do nothing else.
function listener(target = {}) {
  const asked = [];
  const handler = {};
  for (const trap of NAME_TRAPS) {
    handler[trap] = (target, name, ...rest) => {
      asked.push([trap, name]);
      return Reflect[trap](target, name, ...rest);
    };
  }
  return {proxy: new Proxy(target, handler), asked, handler};
}

const marks = asked => asked.map(([trap, name]) =>
  `${trap} ${String(name)}${name.taint?.length ? " tainted" : ""}`).join(", ");

const OPERATIONS = {
  "object[key]": (o, key) => o[key],
  "key in object": (o, key) => key in o,
  "object[key] = 1": (o, key) => { o[key] = 1; },
  "delete object[key]": (o, key) => delete o[key],
  "object[key]++": (o, key) => { o[key]++; },
  "Object.hasOwn": (o, key) => Object.hasOwn(o, key),
  "hasOwnProperty": (o, key) => ({}).hasOwnProperty.call(o, key),
  "propertyIsEnumerable": (o, key) => ({}).propertyIsEnumerable.call(o, key),
  "getOwnPropertyDescriptor": (o, key) =>
    Object.getOwnPropertyDescriptor(o, key),
  "defineProperty": (o, key) =>
    Object.defineProperty(o, key, {value: 1, configurable: true}),
  "defineProperty, as an assignment does": (o, key) =>
    Object.defineProperty(o, key, {value: 1, writable: true, enumerable: true,
                                   configurable: true}),
  "defineProperty, a getter": (o, key) =>
    Object.defineProperty(o, key, {get: () => 1, configurable: true}),
  "__defineGetter__": (o, key) =>
    ({}).__defineGetter__.call(o, key, () => 1),
  "Reflect.get": (o, key) => Reflect.get(o, key),
  "Reflect.has": (o, key) => Reflect.has(o, key),
  "Reflect.set": (o, key) => Reflect.set(o, key, 1),
  "Reflect.deleteProperty": (o, key) => Reflect.deleteProperty(o, key),
  "Reflect.getOwnPropertyDescriptor": (o, key) =>
    Reflect.getOwnPropertyDescriptor(o, key),
  "Reflect.defineProperty": (o, key) =>
    Reflect.defineProperty(o, key, {value: 1, configurable: true}),
};

function everyOperation() {
  const key = taint("home");
  for (const [name, run] of Object.entries(OPERATIONS)) {
    for (const [what, text] of [["home", key], ["7", taint("7")]]) {
      const {proxy, asked} = listener();
      run(proxy, text);
      assertEq(asked.length > 0, true, name);
      for (const [trap, given] of asked) {
        assertEq(given, what, name);
        assertEq(given.taint.length, 1, `${name} of ${what}, ${trap}`);
      }
      // The same operation of the page itself.
      asked.length = 0;
      run(proxy, what);
      assertEq(asked.some(([, given]) => given.taint.length), false, name);
      // With an object that gives the key.
      for (const [given, length] of [[text, 1], [what, 0]]) {
        asked.length = 0;
        run(proxy, {toString: () => given});
        run(proxy, {[Symbol.toPrimitive]: () => given});
        assertEq(asked.length > 0, true, name);
        assertEq(asked.every(([, name]) => name.taint.length === length), true,
                 `an object that gives ${what}, ${name}`);
      }
    }
  }
}

// A proxy behind another one, behind an ordinary object and behind a primitive.
function placesOfTheProxy() {
  const key = taint("home");
  for (const [name, run] of Object.entries(OPERATIONS)) {
    const {proxy, asked} = listener();
    run(new Proxy(proxy, {}), key);
    assertEq(asked.every(([, given]) => given.taint.length === 1), true, name);
  }
  const {proxy, asked} = listener();
  const child = Object.create(proxy);
  child[key];
  key in child;
  child[key] = 1;
  assertEq(marks(asked), "get home tainted, has home tainted, set home tainted");

  class View extends Object {
    read(name) { return super[name]; }
    write(name) { super[name] = 1; }
  }
  asked.length = 0;
  Object.setPrototypeOf(View.prototype, proxy);
  const view = Object.create(null, {
    read: {value: View.prototype.read}, write: {value: View.prototype.write},
  });
  view.read(key);
  view.write(key);
  assertEq(marks(asked.filter(([, given]) => given === "home")),
           "get home tainted, set home tainted");
}

// Code that runs before the trap or in it has names of its own.
function namesOfOtherCode() {
  const key = taint("home");
  const inner = listener();
  const touch = () => { "home" in inner.proxy; inner.proxy.home; };

  // In the getter that gives the trap.
  key in new Proxy({}, {get has() { touch(); }});
  // In the trap.
  key in new Proxy({}, {has() { touch(); return false; }});
  // In a setter and a getter with the same name.
  const accessors = {get home() { touch(); }, set home(value) { touch(); }};
  accessors[key];
  accessors[key] = 1;
  // Where the text of the key is made.
  ({toString() { touch(); return key; }}) in new Proxy({}, {});
  assertEq(inner.asked.length > 0, true);
  assertEq(inner.asked.some(([, name]) => name.taint.length), false);

  // The traps for other names of the same operation get no taint.
  const {proxy, asked} = listener();
  Object.defineProperties(proxy, {home: {value: 1}});
  ({...proxy});
  Object.keys(proxy);
  assertEq(asked.some(([, name]) => name.taint?.length), false);

  // An object that gives a key to another operation while it makes one.
  asked.length = 0;
  ({toString() {
    ({toString: () => key}) in {};
    return "home";
  }}) in proxy;
  assertEq(marks(asked), "has home");

  // After an operation that throws.
  const revoked = Proxy.revocable({}, {});
  revoked.revoke();
  assertThrowsInstanceOf(() => key in revoked.proxy, TypeError);
  asked.length = 0;
  "home" in proxy;
  assertEq(marks(asked), "has home");
}

function elsewhere() {
  if (typeof newGlobal !== "function") {
    return;
  }
  const {proxy, asked, handler} = listener();
  for (const other of [newGlobal(), newGlobal({newCompartment: true})]) {
    other.proxy = proxy;
    other.handler = handler;
    other.key = taint("home");
    asked.length = 0;
    other.eval("key in proxy; proxy[key] = 1; delete proxy[key];" +
               "key in new Proxy({}, handler)");
    for (const [trap, name] of asked) {
      assertEq(name, "home");
      assertEq(name.taint.length, 1, trap);
    }
  }
}

// The checks of what a trap answers still hold, and the text of the key can be
// a rope or in two bytes.
function answersAndTexts() {
  const key = taint("home");
  const fixed = Object.freeze({home: 1});
  assertThrowsInstanceOf(() => key in new Proxy(fixed, {has: () => false}),
                         TypeError);
  assertThrowsInstanceOf(() => {
    "use strict";
    delete new Proxy(fixed, {deleteProperty: () => true})[key];
  }, TypeError);
  for (const text of [taint("ho") + "me/" + taint("page"), taint("\u4e2d")]) {
    const {proxy, asked} = listener();
    text in proxy;
    assertEq(asked[0][1], text);
    assertEq(asked[0][1].taint.length, text.taint.length);
  }
}

// With input records on, an object tells its names to the traps of the one that
// they are copied to, and a state behind a proxy gets a mark for these only.
function statesBehindProxies() {
  if (typeof setInputObjectsEnabled !== "function") {
    return;
  }
  setInputObjectsEnabled(true);
  try {
    const marked = names => [...names].filter(name => name.taint.length).join();
    const state = {};
    const listeners = new Map();
    for (let i = 0; i < 40; i++) {
      state["own" + i] = i;
      listeners.set("own" + i, []);
    }
    const told = [];
    const tell = name => {
      told.push(name);
      listeners.set(name, listeners.get(name) ?? []);
    };
    const query = {own1: 1, [String.tainted("view", "location.search")]: 2, own2: 3};
    const fills = {
      "a write": proxy => { for (const name in query) proxy[name] = query[name]; },
      "Object.assign": proxy => Object.assign(proxy, query),
      "a spread": proxy => Object.assign(proxy, {...query}),
      "fromEntries": proxy =>
        Object.assign(proxy, Object.fromEntries(Object.entries(query))),
      "Reflect.set": proxy => {
        for (const name of Object.keys(query)) Reflect.set(proxy, name, query[name]);
      },
    };
    for (const [trap, set] of Object.entries({
      "target[name]": (target, name, value) => {
        tell(name);
        target[name] = value;
        return true;
      },
      "Reflect.set": (target, name, value, receiver) => {
        tell(name);
        return Reflect.set(target, name, value, receiver);
      },
      "none": undefined,
    })) {
      for (const [way, fill] of Object.entries(fills)) {
        const what = `${way}, trap: ${trap}`;
        const object = {...state};
        const proxy = new Proxy(object, set ? {set} : {});
        told.length = 0;
        listeners.delete("view");
        fill(proxy);
        assertEq(Object.keys(object).length, 41, what);
        assertEq(marked(Object.keys(object)), "view", what);
        assertEq(marked(Object.keys(proxy)), "view", what);
        if (set) {
          assertEq(told.join(), "own1,view,own2", what);
          assertEq(marked(told), "view", what);
          assertEq(marked(listeners.keys()), "view", what);
        }
      }
    }
    // One name of an input, in each way to write it, also behind two proxies.
    const written = {value: 1, writable: true, enumerable: true, configurable: true};
    const writes = {
      "an assignment": (proxy, name) => { proxy[name] = 1; },
      "Reflect.set": (proxy, name) => Reflect.set(proxy, name, 1),
      "defineProperty": (proxy, name) => Object.defineProperty(proxy, name, written),
      "defineProperties": (proxy, name) =>
        Object.defineProperties(proxy, {[name]: written}),
      "Reflect.defineProperty": (proxy, name) =>
        Reflect.defineProperty(proxy, name, written),
    };
    const target = (object, name, value) => { object[name] = value; return true; };
    for (const [way, write] of Object.entries(writes)) {
      for (const [handler, outer] of [[{}], [{set: target}], [{set: Reflect.set}],
                                      [{}, {}], [{set: target}, {}],
                                      [{}, {set: Reflect.set}],
                                      [{set: Reflect.set}, {set: Reflect.set}]]) {
        const object = {own: 1};
        let proxy = new Proxy(object, handler);
        proxy = outer ? new Proxy(proxy, outer) : proxy;
        write(proxy, String.tainted("own", "location.search"));
        assertEq(marked(Object.keys(object)), "", `${way}, a name of the page`);
        write(proxy, String.tainted("view", "location.search"));
        assertEq(marked(Object.keys(object)), "view", way);
      }
    }

    // A trap that hides a name from a copy, and one that has another name.
    const hiding = new Proxy(query, {ownKeys: () => ["own1", "own2"]});
    for (const copy of [{...hiding}, Object.assign({}, hiding)]) {
      copy.view = 1;
      assertEq(marked(Object.keys(copy)), "", "a name that a trap hides");
    }

    // A trap that keeps the name elsewhere, and one that refuses it.
    const kept = {};
    for (const set of [(_, name, value) => { kept[name] = value; return true; },
                       () => false]) {
      const object = {own: 1};
      Object.assign(new Proxy(object, {set: (...args) => set(...args) || true}), query);
      assertEq(isInputObject(object), false);
    }
    assertEq(marked(Object.keys(kept)), "view");
    const defined = listener();
    Object.defineProperties(defined.proxy,
                            {own: {value: 1}, [String.tainted("view", "location.search")]: {}});
    assertEq(marks(defined.asked), "defineProperty own, defineProperty view tainted");
  } finally {
    setInputObjectsEnabled(false);
  }
}

// In code that is compiled, with plain and tainted keys in turn, one proxy and
// many of them.
function hotCode() {
  for (const [name, run] of Object.entries(OPERATIONS)) {
    const place = new Function("run", "return (o, key) => run(o, key);")(run);
    const many = Array.from({length: 12}, () => listener());
    const keys = ["home", taint("home"), "home",
                  {toString: () => String(taint("home"))}];
    for (let i = 0; i < 400; i++) {
      const {proxy, asked} = many[i < 200 ? 0 : i % many.length];
      asked.length = 0;
      place(proxy, keys[i % 4]);
      assertEq(asked.every(([, given]) => given.taint.length === (i & 1)), true,
               `${name}, round ${i}`);
    }
  }
}

// The text that an object gives lives as long as the operation.
function garbage() {
  if (typeof gczeal !== "function") {
    return;
  }
  const {proxy, asked} = listener();
  for (const mode of [2, 7, 14]) {
    gczeal(mode, 1);
    for (let i = 0; i < 3; i++) {
      ({toString: () => taint("ho" + "me" + i).slice(0, 4)}) in proxy;
    }
    gczeal(0);
  }
  assertEq(marks(asked), Array(9).fill("has home tainted").join(", "));
}

everyOperation();
placesOfTheProxy();
garbage();
namesOfOtherCode();
elsewhere();
answersAndTexts();
statesBehindProxies();
hotCode();

if (typeof reportCompare === "function")
  reportCompare(true, true);
