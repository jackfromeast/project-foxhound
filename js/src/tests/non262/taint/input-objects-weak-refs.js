// |reftest| skip-if(!xulRuntime.shell||!this.hasOwnProperty("gc")) -- needs gc and drainJobQueue
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The marks of input objects keep nothing alive: a WeakRef, a WeakMap and a
// FinalizationRegistry see the same objects die with and without taint.

const MAKERS = {
  key: text => ({[text]: 1}),
  value: text => ({a: text}),
  map: text => new Map([[text, text]]),
  set: text => new Set([text]),
  parsed: text => JSON.parse(text),
  inner: text => JSON.parse(text).a,
  assigned: text => Object.assign({}, {[text]: 1}),
  inherited: text => Object.create({[text]: 1}),
  cloned: text => deserialize(serialize({[text]: text})),
  keys: text => Object.keys({[text]: 1}),
  error: text => new Error(text),
};

function collected(text) {
  const finalized = [];
  const registry = new FinalizationRegistry(name => finalized.push(name));
  const table = new WeakMap();
  const refs = [];
  (function () {
    for (const [name, make] of Object.entries(MAKERS)) {
      const object = make(text);
      for (const key in object) {
        object[key];
      }
      refs.push(new WeakRef(object));
      registry.register(object, name);
      table.set(object, text);
    }
  })();
  drainJobQueue();
  gc();
  drainJobQueue();
  drainInputRecords();
  return `${refs.filter(ref => ref.deref()).length} alive, finalized ${finalized.sort()}`;
}

const TEXT = '{"a":{"b":"c"}}';
const expected = `0 alive, finalized ${Object.keys(MAKERS).sort()}`;
for (const records of [false, true]) {
  setInputObjectsEnabled(records);
  setInputRecording(records);
  assertEq(collected(TEXT), expected);
  assertEq(collected(String.tainted(TEXT, "location.hash")), expected);
}
setInputRecording(false);
setInputObjectsEnabled(false);

if (typeof reportCompare === "function")
  reportCompare(true, true);
