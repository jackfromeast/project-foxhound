// |reftest| skip-if(!xulRuntime.shell) fails -- str.taint makes three objects for every step of every range at once (str_taint_getter in String.cpp)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Who reads only where a text is tainted pays nothing for the steps of its
// flows: str.taint makes the same number of objects for a short and a long flow.

enableShellAllocationMetadataBuilder();
const objectsSoFar = () => getAllocationMetadata({}).index;

function objectsOfRead(text) {
  const before = objectsSoFar();
  text.taint;
  return objectsSoFar() - before;
}

const short = String.tainted("fxvalue", "location.search");
const long = short.toUpperCase().slice(1).trim().toLowerCase().substring(1);
assertEq(long.taint.length, 1);
assertEq(long.taint[0].flow.length > short.taint[0].flow.length, true);
assertEq(objectsOfRead(long), objectsOfRead(short));

if (typeof reportCompare === "function")
  reportCompare(true, true);
