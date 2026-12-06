/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

function checkMarkedSurvivors() {
  let parsed = JSON.parse(
      String.tainted('{"nested":{"value":"safe"}}', "location.search"));
  let cloned = deserialize(
      serialize({value: String.tainted("clone", "location.search")}, [],
                {scope: "DifferentProcess"}),
      {scope: "DifferentProcess"});
  let other = newGlobal({newCompartment: true});
  other.eval(
      `var remote = JSON.parse(String.tainted('{"value":1}', "location.search"));`);
  let remote = other.remote;

  for (let i = 0; i < 80; i++) {
    let transient = {value: String.tainted("temporary", "location.search")};
    assertEq(isInputObject(transient), true);
  }
  gc();
  assertEq(isInputObject(parsed), true);
  assertEq(isInputObject(parsed.nested), true);
  assertEq(isInputObject(cloned), true);
  assertEq(isInputObject(remote), true);

  setInputRecording(true);
  let value = parsed.nested.value;
  let cloneValue = cloned.value;
  let records = drainInputRecords().filter(record => record.kind === "property");
  setInputRecording(false);
  assertEq(value, "safe");
  assertEq(cloneValue, "clone");
  assertEq(records.some(record => record.key === "value"), true);
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    checkMarkedSurvivors();
    if (typeof gczeal === "function") {
      for (let mode of [2, 14]) {
        gczeal(mode, 1);
        try {
          checkMarkedSurvivors();
        } finally {
          gczeal(0);
        }
      }
    }
  } finally {
    setInputRecording(false);
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
