// |reftest| skip-if(!xulRuntime.shell)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Foxhound: optimized code that compares two objects depends on the fuse that
// the first read of the source of a message pops. The compiler has to know this
// fuse, and code that runs when it is popped has to record from then on. With
// the records on and off, each in a realm of its own.

const ROUNDS = 1000;

const CODE = `
  const wrapped = newGlobal({newCompartment: true}).eval("({})");
  const [plain, again] = [{x: 1}, {x: 1}];
  let isOptimized;
  function same(a, b) {
    isOptimized = inIon();
    return a === b;
  }
  // Until the comparison is optimized code. Without Ion inIon() gives a text.
  function warmUp() {
    let equal = 0;
    let rounds = 0;
    do {
      for (let i = 0; i < 2000; i++) {
        equal += same(i & 1 ? plain : again, plain);
      }
      rounds++;
    } while (!isOptimized && rounds < 500);
    return Boolean(isOptimized) && equal === 1000 * rounds;
  }
  // The fuse is popped after the first half, by the code that compares.
  function compareWindows(rounds, pops) {
    let equal = 0;
    for (let i = 0; i < 2 * rounds; i++) {
      if (pops && i === rounds) {
        popAllFusesInRealm();
      }
      equal += same(wrapped, i & 1 ? wrapped : plain);
    }
    return equal;
  }
`;

function countRecords(run) {
  setInputRecording(true);
  run();
  const {length} = drainInputRecords();
  setInputRecording(false);
  return length;
}

for (const isOn of [false, true]) {
  for (const pops of [false, true]) {
    const what = `records ${isOn ? "on" : "off"}, source ${pops ? "read" : "not read"}`;
    setInputComparisonsEnabled(isOn);
    const realm = newGlobal();
    realm.evaluate(CODE);
    assertEq(countRecords(() => assertEq(realm.eval("warmUp()"), true, what)), 0, what);
    const run = `compareWindows(${ROUNDS}, ${pops})`;
    assertEq(countRecords(() => assertEq(realm.eval(run), ROUNDS, what)), isOn && pops ? ROUNDS : 0, what);
    // The same function, hot again with objects of the page.
    assertEq(countRecords(() => assertEq(realm.eval("warmUp()"), true, what)), 0, what);
  }
}
setInputComparisonsEnabled(false);

if (typeof reportCompare === "function")
  reportCompare(true, true);
