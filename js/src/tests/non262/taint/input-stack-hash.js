// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The hash of a stack tells whether its callers are known already, so one hash must
// never stand for two lists of them. Equal functions share their bytecode, and code
// that is thrown away gives its address to other code.

const options = getJitCompilerOptions();
// A compiler in the background would put the code elsewhere in each run.
setJitCompilerOption("offthread-compilation.enable", 0);
setJitCompilerOption("baseline.warmup.trigger", 10);
setJitCompilerOption("ion.warmup.trigger", 60);

const fake = new FakeDOMObject();
const meaning = new Map();
for (let round = 0; round < 10; round++) {
  const read = new Function("fake", "return function read(name) { return fake.doFoo(name); }")(fake);
  const askers = Array.from({length: 10}, (_, i) =>
    new Function("read", `${"\n".repeat((round * 7 + i) % 9)}return function ask${round}x${i}(name) { return read(name); }`)(read));
  const drive = new Function("return function drive(ask) { ask('x'); }")();

  setInputRecording(true, 8);
  for (const ask of askers) {
    for (let i = 0; i < 400; i++) {
      drive(ask);
    }
  }
  const records = drainInputRecords();
  setInputRecording(false);
  assertEq(records.length, 4000);
  for (const {callers, stackHash, tier} of records) {
    const list = callers.join("\n");
    assertEq(meaning.get(stackHash) ?? list, list, `round ${round}, ${tier}`);
    meaning.set(stackHash, list);
  }
  gc();
  gc(undefined, "shrinking");
}

// The same stack keeps its hash, or a page would pay for a walk at each read.
const read = name => fake.doFoo(name);
setInputRecording(true, 8);
for (let i = 0; i < 20000; i++) {
  read("x");
}
const hashes = new Set(drainInputRecords().map(({stackHash}) => stackHash));
setInputRecording(false);
assertEq(hashes.size < 10, true, `${hashes.size} hashes of one stack`);

setJitCompilerOption("ion.warmup.trigger", options["ion.warmup.trigger"]);
setJitCompilerOption("baseline.warmup.trigger", options["baseline.warmup.trigger"]);
setJitCompilerOption("offthread-compilation.enable", options["offthread-compilation.enable"]);

if (typeof reportCompare === "function")
  reportCompare(true, true);
