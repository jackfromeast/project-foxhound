// |reftest| skip-if(!xulRuntime.shell) fails -- a search for an input in a text of the page makes no record (DirectedInputMask in InputCompare.cpp)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// "en,fr,de".includes(input) asks whether the input is one of a few words, as
// ["en", "fr", "de"].includes(input) does, and has a record like it.

const input = String.tainted("fr", "location.search");
const SEARCHES = {
  includes: text => text.includes(input),
  indexOf: text => text.indexOf(input),
  startsWith: text => text.startsWith(input),
  endsWith: text => text.endsWith(input),
};

setInputComparisonsEnabled(true);
setInputRecording(true);
Object.values(SEARCHES).forEach(search => search("en,fr,de"));
const told = drainInputRecords().filter(r => r.kind === "compare");
setInputRecording(false);
setInputComparisonsEnabled(false);

assertEq(told.map(r => `${r.operation} ${r.present}`).join(),
         "includes true,indexOf true,startsWith false,endsWith false");

if (typeof reportCompare === "function")
  reportCompare(true, true);
