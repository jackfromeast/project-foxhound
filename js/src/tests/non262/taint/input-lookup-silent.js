// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// These ways to look an input up should make a lookup record and make none
// (taint/docs/InputReports.md). When one of them makes it, move it into
// input-lookup.js.

const text = String.tainted("home", "location.search");
const table = {home: 1, cart: 2};
const names = new Set(["home", "cart"]);

const SILENT = {
  "Reflect.get": () => Reflect.get(table, text),
  "Reflect.has": () => Reflect.has(table, text),
  "getOwnPropertyDescriptor": () => Object.getOwnPropertyDescriptor(table, text),
  "propertyIsEnumerable": () => table.propertyIsEnumerable(text),
  "delete": () => delete {...table}[text],
  "Map.prototype.delete": () => new Map([["home", 1]]).delete(text),
  "Set.prototype.delete": () => new Set(names).delete(text),
  "isSubsetOf": () => new Set([text]).isSubsetOf(names),
  "a method given to a builtin": () => [text].filter(names.has, names),
  "a key that is an object": () => table[[text]],
  "an array with names": () => Object.assign([], table)[text],
  "a number in an object": () =>
    ({200: 1, 404: 2})[String.tainted("200", "location.search")],
};

function lookups(run) {
  setInputRecording(true);
  try {
    run();
    return drainInputRecords().filter(({kind}) => kind === "lookup").length;
  } finally {
    setInputRecording(false);
  }
}

setInputLookupsEnabled(true);
try {
  for (const [way, run] of Object.entries(SILENT)) {
    assertEq(lookups(run), 0, way);
  }
  assertEq(lookups(() => table[text]), 1, "a read by the text itself");
} finally {
  setInputLookupsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
