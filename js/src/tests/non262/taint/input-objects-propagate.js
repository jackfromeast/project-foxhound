/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

function attacker(value) {
  return String.tainted(value, "location.search");
}

function marked(json) {
  const object = JSON.parse(attacker(json));
  assertEq(isInputObject(object), true);
  return object;
}

function assignPropagationTest() {
  const clean = {answer: 1};
  for (let i = 0; i < 20; i++) {
    assertEq(isInputObject(Object.assign({}, clean)), false);
  }

  assertEq(isInputObject(Object.assign({}, marked('{"answer":1}'))), true);
  assertEq(isInputObject(Object.assign({}, marked("{}"))), true);
  assertEq(isInputObject(Object.assign({}, clean)), false);

  const target = marked('{"original":1}');
  Object.assign(target, {added: 2});
  assertEq(isInputObject(target), true);

  const accessor = marked('{"a":1}');
  Object.defineProperty(accessor, "computed", {
    enumerable: true,
    get() { return 2; },
  });
  assertEq(isInputObject(Object.assign({}, accessor)), true);

  const proxy = new Proxy(marked('{"a":1}'), {});
  assertEq(isInputObject(Object.assign({}, proxy)), true);

  const other = newGlobal({newCompartment: true});
  other.eval("var source = JSON.parse(String.tainted('{\"ccw\":1}', 'location.search'));");
  assertEq(isInputObject(Object.assign({}, other.source)), true);
  assertEq(isInputObject({...other.source}), true);
  const {ccw, ...ccwRest} = other.source;
  assertEq(ccw, 1);
  assertEq(isInputObject(ccwRest), true);
}

function copyPropagationTest() {
  const source = marked('{"a":1,"b":2}');
  assertEq(isInputObject({...source}), true);
  const {a, ...rest} = source;
  assertEq(a, 1);
  assertEq(isInputObject(rest), true);

  const indexed = marked('{"0":"a","fxdecoy":"1"}');
  assertEq(isInputObject({...indexed}), true);

  assertEq(isInputObject(Object.fromEntries([[attacker("route"), 1]])), true);
  assertEq(isInputObject(Object.fromEntries([["route", attacker("value")]])), true);

  const roundTrip = JSON.parse(JSON.stringify(marked('{"number":1}')));
  assertEq(isInputObject(roundTrip), true);
  const nested = marked('{"number":1}');
  assertEq(isInputObject(JSON.parse(JSON.stringify([nested]))[0]), true);
  assertEq(isInputObject(JSON.parse(JSON.stringify({nested})).nested), true);
}

function integrityLevelTest() {
  for (const operation of ["freeze", "seal", "preventExtensions"]) {
    const shared = marked('{"shared":1}');
    const dictionary = marked('{"remove":0,"dictionary":1,"last":2}');
    delete dictionary.remove;
    Object[operation](shared);
    Object[operation](dictionary);
    assertEq(isInputObject(shared), true, operation + " shared");
    assertEq(isInputObject(dictionary), true, operation + " dictionary");

    setInputRecording(true);
    assertEq(shared.shared, 1);
    assertEq(dictionary.dictionary, 1);
    const records = drainInputRecords().filter(record =>
      record.kind === "property" && record.present);
    setInputRecording(false);
    assertEq(records.filter(record => record.key === "shared").length, 1,
             operation + " shared read");
    assertEq(records.filter(record => record.key === "dictionary").length, 1,
             operation + " dictionary read");
  }
}

function prefEnableCopyTest() {
  setInputObjectsEnabled(false);
  const value = attacker("late value");
  function makeSource(answer) { return {answer}; }
  const plain = makeSource(value);
  const clean = makeSource("clean");
  const uncached = {unique: value};
  const self = {first: value, second: attacker("second source")};
  const existingTarget = {answer: "clean"};
  const nativeSource = new Date(0);
  nativeSource.answer = value;
  const proxySource = new Proxy(plain, {});
  const indexed = {0: value};
  const entries = [["entry", value]];
  assertEq(isInputObject(plain), false);
  assertEq(isInputObject(uncached), false);
  assertEq(isInputObject(self), false);

  setInputObjectsEnabled(true);
  for (let i = 0; i < 20; i++) {
    Object.assign({}, clean);
  }
  assertEq(isInputObject(Object.assign({}, plain)), true, "cached plain copy");
  assertEq(isInputObject(Object.assign({}, uncached)), true,
           "uncached plain copy");
  Object.assign(existingTarget, plain);
  assertEq(isInputObject(existingTarget), true, "existing slot copy");
  Object.assign(self, self);
  assertEq(isInputObject(self), true, "self copy");
  assertEq(isInputObject(Object.assign({}, nativeSource)), true,
           "native source copy");
  assertEq(isInputObject(Object.assign({}, proxySource)), true,
           "slow proxy copy");
  assertEq(isInputObject({...plain}), true, "spread native copy");
  assertEq(isInputObject({...indexed}), true, "spread indexed copy");
  assertEq(isInputObject(Object.fromEntries(entries)), true, "fromEntries");
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    assignPropagationTest();
    copyPropagationTest();
    integrityLevelTest();
    prefEnableCopyTest();
  } finally {
    setInputRecording(false);
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
