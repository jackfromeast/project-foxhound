// |reftest| skip-if(!xulRuntime.shell) fails -- the brace is tainted on purpose, so that JSON.parse knows an object whose names are input (SerializeJSONObject in JSON.cpp)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// JSON.stringify writes the braces itself. When only the names of an object
// are input, nothing in its text that a page can see is tainted.
// input-objects-propagate.js has the other half: JSON.parse of this text still
// gives an object whose names are input.

setInputObjectsEnabled(true);
const object = Object.fromEntries([[String.tainted("name", "location.search"), "a text of the page"]]);
const text = JSON.stringify(object);
setInputObjectsEnabled(false);
assertEq(text, '{"name":"a text of the page"}');
assertEq(text.taint.map(({begin, end}) => `${begin}-${end}`).join(), "");

if (typeof reportCompare === "function")
  reportCompare(true, true);
