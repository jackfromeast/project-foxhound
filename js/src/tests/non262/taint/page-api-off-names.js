// |reftest| shell-option(--setpref=tainting_page_api=false) skip-if(!xulRuntime.shell) -- needs shell-options
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// With the page taint API off a page finds no name of it.

assertEq(Reflect.ownKeys(String).join(), "fromCharCode,fromCodePoint,raw,prototype,length,name");
assertEq(Reflect.ownKeys(String.prototype).filter(key => /taint/.test(String(key))).length, 0);
assertEq(Reflect.ownKeys(globalThis).filter(key => /foxhound/i.test(String(key))).length, 0);

if (typeof reportCompare === "function")
  reportCompare(true, true);
