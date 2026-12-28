/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The get trap of a proxy gets the text of a tainted key with its taint, in the
// interpreter and in compiled code.

const view = {get(target, key) { return "/view/" + key; }};

const BASELINE_ROUNDS = 300;
const ION_ROUNDS = 2500;

// A place of its own for each kind of proxy, so that each gets its own stubs.
const placeOf = code => new Function("object", "key", `return ${code};`);

function assertEveryCall(make, name, {rounds = BASELINE_ROUNDS,
                                      read = placeOf("object[key]")} = {}) {
  const key = taint("home");
  for (let i = 0; i < rounds; i++) {
    const text = read(make(i), key);
    assertEq(text + text.taint.length, "/view/home1", name);
  }
  assertRangesTainted(read(make(0), key), [6, STR_END]);
  assertNotTainted(read(make(0), "home"));
}

function trapTest() {
  const one = new Proxy({home: 1}, view);
  assertEveryCall(() => one, "one proxy", {rounds: ION_ROUNDS});
  assertEveryCall(() => one, "Reflect.get",
                  {read: placeOf("Reflect.get(object, key)")});
  assertRangesTainted(one[taint("7")], [6, STR_END]);
}

// Proxies that compiled code serves by its general stub for proxies.
function otherProxiesTest() {
  const outer = new Proxy(new Proxy({}, {}), view);
  assertEveryCall(() => outer, "a proxy as target", {rounds: ION_ROUNDS});
  for (const [name, proxy] of Object.entries({
    "a getter that gives the trap": new Proxy({}, {get get() { return view.get; }}),
    "a trap behind a proxy without one": new Proxy(new Proxy({}, view), {}),
  })) {
    assertEveryCall(() => proxy, name);
  }
}

function manyProxiesTest() {
  const many = Array.from({length: 40}, (_, i) =>
    new Proxy({["own" + i]: 1}, {["other" + i]: 1, get: view.get}));
  assertEveryCall(i => many[i % many.length], "many proxies and handlers");
}

function superTest() {
  class View extends Object {
    read(key) { return super[key]; }
  }
  Object.setPrototypeOf(View.prototype, new Proxy({}, view));
  const object = Object.create(View.prototype);
  Object.defineProperty(object, "read", {value: View.prototype.read});
  assertEveryCall(() => object, "super",
                  {read: (object, key) => object.read(key)});
}

function otherKeysTest() {
  const read = placeOf("object[key]");
  const keys = [];
  const proxy = new Proxy([7, 8], {get(target, key, receiver) {
    keys.push(typeof key);
    return Reflect.get(target, key, receiver);
  }});
  assertEq(read(proxy, taint("1")), 8);
  assertEq(read(proxy, taint("length")), 2);
  assertEq(read(new Proxy([7, 8], {}), taint("1")), 8);
  assertEq(keys.join(), "string,string");
  // The checks of the result still hold.
  const fixed = new Proxy(Object.freeze({home: 1}), {get: () => 2});
  assertThrowsInstanceOf(() => read(fixed, taint("home")), TypeError);
  const {proxy: revoked, revoke} = Proxy.revocable({}, view);
  revoke();
  assertThrowsInstanceOf(() => read(revoked, taint("home")), TypeError);
}

trapTest();
otherProxiesTest();
manyProxiesTest();
superTest();
otherKeysTest();

if (typeof reportCompare === "function")
  reportCompare(true, true);
