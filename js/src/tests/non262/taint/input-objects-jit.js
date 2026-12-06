/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

const warmupCount = 3000;

function attackerString(text) {
  return String.tainted(text, "location.search");
}

function testWriteGuards() {
  function setSlot(object, value) { object.slot = value; }
  function addSlot(object, value) { object.added = value; }
  function setKey(object, key) { object[key] = 1; }
  function setIndex(object, key, value) { object[key] = value; }
  function setDense(object, value) { object[0] = value; }
  function setHole(object, value) { object[1] = value; }
  function setSparse(object, value) { object[10000] = value; }
  function makeLiteral(value) { return {filter: value}; }
  function makeHoleTarget() {
    let object = {0: "head", 1: "removed", 2: "tail"};
    delete object[1];
    return object;
  }

  for (let i = 0; i < warmupCount; i++) {
    setSlot({slot: "clean"}, "clean");
    addSlot({}, "clean");
    setKey({}, "dynamic");
    setIndex({0: "clean"}, "0", 1);
    setDense({0: "clean"}, "clean");
    setHole(makeHoleTarget(), "clean");
    let sparse = {};
    sparse[10000] = "clean";
    setSparse(sparse, "clean");
    makeLiteral("clean");
  }

  let valueTarget = {slot: "clean"};
  setSlot(valueTarget, attackerString("value"));
  assertEq(isInputObject(valueTarget), true);

  const child = {fxdecoy: attackerString("1")};
  assertEq(isInputObject(child), true);
  let nestedTarget = {slot: "clean"};
  setSlot(nestedTarget, child);
  assertEq(isInputObject(nestedTarget), true);
  let addedTarget = {};
  addSlot(addedTarget, child);
  assertEq(isInputObject(addedTarget), true);
  assertEq(isInputObject(makeLiteral(child)), true);
  let cleanChildTarget = {slot: "clean"};
  setSlot(cleanChildTarget, {fxdecoy: "1"});
  assertEq(isInputObject(cleanChildTarget), false);

  let key = attackerString("dynamic");
  let firstKeyTarget = {};
  setKey(firstKeyTarget, key);
  assertEq(isInputObject(firstKeyTarget), true);
  let reusedKeyTarget = {};
  setKey(reusedKeyTarget, key);
  assertEq(isInputObject(reusedKeyTarget), true);

  let indexTarget = {0: "clean"};
  setIndex(indexTarget, attackerString("0"), 1);
  assertEq(isInputObject(indexTarget), true);

  let denseTarget = {0: "clean"};
  setDense(denseTarget, attackerString("dense"));
  assertEq(isInputObject(denseTarget), true);
  let denseNestedTarget = {0: "clean"};
  setDense(denseNestedTarget, child);
  assertEq(isInputObject(denseNestedTarget), true);

  let holeTarget = makeHoleTarget();
  setHole(holeTarget, attackerString("hole"));
  assertEq(isInputObject(holeTarget), true);
  let holeNestedTarget = makeHoleTarget();
  setHole(holeNestedTarget, child);
  assertEq(isInputObject(holeNestedTarget), true);

  let sparseTarget = {};
  sparseTarget[10000] = "clean";
  setSparse(sparseTarget, attackerString("sparse"));
  assertEq(isInputObject(sparseTarget), true);
  let sparseNestedTarget = {};
  sparseNestedTarget[10000] = "clean";
  setSparse(sparseNestedTarget, child);
  assertEq(isInputObject(sparseNestedTarget), true);
}

function testReadGuards() {
  function readSlot(object) { return object.slot; }
  function readDense(object) { return object[0]; }
  function readSparse(object) { return object[10000]; }
  function hasSlot(object) { return "slot" in object; }
  function hasOwnSlot(object) { return Object.hasOwn(object, "slot"); }

  for (let i = 0; i < warmupCount; i++) {
    let object = {slot: "clean", 0: "clean"};
    object[10000] = "clean";
    readSlot(object);
    readDense(object);
    readSparse(object);
    hasSlot(object);
    hasOwnSlot(object);
  }

  let marked = {slot: attackerString("value"), 0: "dense"};
  marked[10000] = "sparse";
  setInputRecording(true);
  assertEq(readSlot(marked), "value");
  assertEq(readDense(marked), "dense");
  assertEq(readSparse(marked), "sparse");
  assertEq(hasSlot(marked), true);
  assertEq(hasOwnSlot(marked), true);
  let records = drainInputRecords().filter(record => record.kind === "property");
  setInputRecording(false);

  for (let key of ["slot", "0", "10000"]) {
    assertEq(records.some(record => record.key === key && record.present),
             true, key);
  }
  assertEq(records.some(record => record.operation === "In" &&
                                  record.key === "slot"), true);
  assertEq(records.some(record => record.operation === "HasOwn" &&
                                  record.key === "slot"), true);
}

function makeDifferentShape(index) {
  let object = {slot: "clean", 0: "dense"};
  object[10000] = "sparse";
  object["shape" + index] = index;
  return object;
}

function testMegamorphicWriteGuards() {
  function setSlot(object, value) { object.slot = value; }
  function setElement(object, key, value) { object[key] = value; }

  let shapes = [];
  for (let i = 0; i < 20; i++) {
    shapes.push(makeDifferentShape(i));
  }
  for (let i = 0; i < warmupCount; i++) {
    let object = shapes[i % shapes.length];
    setSlot(object, "clean");
    setElement(object, "slot", "clean");
  }

  let valueTarget = makeDifferentShape(0);
  setSlot(valueTarget, attackerString("value"));
  assertEq(isInputObject(valueTarget), true);

  let elementValueTarget = makeDifferentShape(1);
  setElement(elementValueTarget, "slot", attackerString("element value"));
  assertEq(isInputObject(elementValueTarget), true);

  const child = {fxdecoy: attackerString("1")};
  let nestedTarget = makeDifferentShape(4);
  setSlot(nestedTarget, child);
  assertEq(isInputObject(nestedTarget), true);
  let nestedElementTarget = makeDifferentShape(5);
  setElement(nestedElementTarget, "slot", child);
  assertEq(isInputObject(nestedElementTarget), true);
  let cleanChildTarget = makeDifferentShape(6);
  setSlot(cleanChildTarget, {fxdecoy: "1"});
  assertEq(isInputObject(cleanChildTarget), false);

  let key = attackerString("slot");
  let keyTarget = makeDifferentShape(2);
  setElement(keyTarget, key, "clean");
  assertEq(isInputObject(keyTarget), true);
  let reusedKeyTarget = makeDifferentShape(3);
  setElement(reusedKeyTarget, key, "clean");
  assertEq(isInputObject(reusedKeyTarget), true);
}

function assertRecordCount(records, operation, key, expected) {
  let count = records.filter(record => record.operation === operation &&
                                       record.key === key &&
                                       record.present).length;
  assertEq(count, expected, operation + " " + key);
}

function testMegamorphicReadGuards() {
  function readSlot(object) { return object.slot; }
  function readDense(object) { return object[0]; }
  function readSparse(object) { return object[10000]; }
  function hasSlot(object) { return "slot" in object; }
  function hasDense(object) { return 0 in object; }
  function hasOwnSlot(object) { return Object.hasOwn(object, "slot"); }
  function hasOwnDense(object) { return Object.hasOwn(object, 0); }

  let shapes = [];
  for (let i = 0; i < 20; i++) {
    shapes.push(makeDifferentShape(i));
  }
  for (let i = 0; i < warmupCount; i++) {
    let object = shapes[i % shapes.length];
    readSlot(object);
    readDense(object);
    readSparse(object);
    hasSlot(object);
    hasDense(object);
    hasOwnSlot(object);
    hasOwnDense(object);
  }

  let marked = makeDifferentShape(0);
  marked.slot = attackerString("value");
  assertEq(isInputObject(marked), true);
  const readCount = 40;
  setInputRecording(true);
  for (let i = 0; i < readCount; i++) {
    assertEq(readSlot(marked), "value");
    assertEq(readDense(marked), "dense");
    assertEq(readSparse(marked), "sparse");
    assertEq(hasSlot(marked), true);
    assertEq(hasDense(marked), true);
    assertEq(hasOwnSlot(marked), true);
    assertEq(hasOwnDense(marked), true);
  }
  let records = drainInputRecords().filter(record => record.kind === "property");
  setInputRecording(false);

  assertRecordCount(records, "GetProp", "slot", readCount);
  assertRecordCount(records, "GetElem", "0", readCount);
  assertRecordCount(records, "GetElem", "10000", readCount);
  assertRecordCount(records, "In", "slot", readCount);
  assertRecordCount(records, "In", "0", readCount);
  assertRecordCount(records, "HasOwn", "slot", readCount);
  assertRecordCount(records, "HasOwn", "0", readCount);
}

function testCrossCompartmentReadGuard() {
  const other = newGlobal({newCompartment: true});
  other.eval("var clean = {redirect_url: 'clean'};");
  other.eval("var marked = {redirect_url: String.tainted('target', 'location.search')};");
  assertEq(isInputObject(other.marked), true);

  function readRedirect(object) { return object.redirect_url; }
  for (let i = 0; i < warmupCount; i++) {
    readRedirect(other.clean);
  }

  const readCount = 40;
  setInputRecording(true);
  for (let i = 0; i < readCount; i++) {
    assertEq(readRedirect(other.marked), "target");
  }
  let records = drainInputRecords().filter(record => record.kind === "property");
  setInputRecording(false);
  assertRecordCount(records, "GetProp", "redirect_url", readCount);
}

function testObjectCreateGuard() {
  function createChild(prototype) { return Object.create(prototype); }
  function readInherited(object) { return object.inherited; }

  let cleanPrototype = {inherited: "clean"};
  for (let i = 0; i < warmupCount; i++) {
    assertEq(readInherited(createChild(cleanPrototype)), "clean");
  }

  let markedPrototype = {inherited: attackerString("value")};
  assertEq(isInputObject(markedPrototype), true);
  let child = createChild(markedPrototype);
  const readCount = 40;
  setInputRecording(true);
  for (let i = 0; i < readCount; i++) {
    assertEq(readInherited(child), "value");
  }
  let records = drainInputRecords().filter(record => record.kind === "property");
  setInputRecording(false);
  assertRecordCount(records, "GetProp", "inherited", readCount);
}

function configureIteratorIndexJit() {
  setJitCompilerOption("baseline.warmup.trigger", 10);
  setJitCompilerOption("ion.warmup.trigger", 100);
  setJitCompilerOption("offthread-compilation.enable", 0);
}

function testIteratorIndexReadGuard() {
  function scan(object) {
    const keys = Object.keys(object);
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      const child = object[key];
      if (typeof child === "object" && child !== null) {
        return true;
      }
    }
    return false;
  }

  let cleanResults = 0;
  for (let i = 0; i < warmupCount; i++) {
    cleanResults += scan({fxdecoy: "1"});
  }
  assertEq(cleanResults, 0);

  const marked = {fxdecoy: attackerString("1")};
  assertEq(isInputObject(marked), true);
  const readCount = 200;
  setInputRecording(true);
  let markedResults = 0;
  for (let i = 0; i < readCount; i++) {
    markedResults += scan(marked);
  }
  assertEq(markedResults, 0);
  const records = drainInputRecords().filter(record => record.kind === "property");
  setInputRecording(false);
  assertRecordCount(records, "GetElem", "fxdecoy", readCount);
}

function testIteratorIndexHasOwnGuard() {
  function scan(object) {
    const keys = Object.keys(object);
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      if (Object.hasOwn(object, key)) {
        return true;
      }
    }
    return false;
  }

  for (let i = 0; i < warmupCount; i++) {
    scan({fxdecoy: "1"});
  }

  const marked = {fxdecoy: attackerString("1")};
  assertEq(isInputObject(marked), true);
  const readCount = 200;
  setInputRecording(true);
  for (let i = 0; i < readCount; i++) {
    assertEq(scan(marked), true);
  }
  const records = drainInputRecords().filter(record => record.kind === "property");
  setInputRecording(false);
  assertRecordCount(records, "HasOwn", "fxdecoy", readCount);
}

function testIteratorIndexWriteGuard() {
  function write(object, value) {
    const keys = Object.keys(object);
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      object[key] = value;
    }
  }

  for (let i = 0; i < warmupCount; i++) {
    write({fxdecoy: "clean"}, "clean");
  }

  const value = attackerString("value");
  for (let i = 0; i < 200; i++) {
    const target = {fxdecoy: "clean"};
    write(target, value);
    assertEq(target.fxdecoy, "value");
    assertEq(isInputObject(target), true);
  }
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    testWriteGuards();
    testReadGuards();
    testMegamorphicWriteGuards();
    testMegamorphicReadGuards();
    testCrossCompartmentReadGuard();
    testObjectCreateGuard();
    configureIteratorIndexJit();
    testIteratorIndexReadGuard();
    testIteratorIndexHasOwnGuard();
    testIteratorIndexWriteGuard();
  } finally {
    setInputRecording(false);
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
