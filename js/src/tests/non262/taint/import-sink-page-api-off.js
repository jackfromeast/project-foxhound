// |reftest| shell-option(--setpref=tainting_page_api=false) skip-if(!xulRuntime.shell) -- needs drainJobQueue and shell-options
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Foxhound: with the page taint API off no sink sends a report, and a dynamic
// import of a tainted specifier goes on.

assertEq(String.tainted, undefined);
const privileged = newGlobal({newCompartment: true, systemPrincipal: true});
const specifier = privileged.String.tainted("javascript: export default 1;", "location.search");
privileged.specifier = specifier;
assertEq(privileged.eval("specifier.taint.length"), 1);

let value;
import(specifier).then(module => { value = module.default; });
drainJobQueue();
assertEq(value, 1);

if (typeof reportCompare === "function")
  reportCompare(true, true);
