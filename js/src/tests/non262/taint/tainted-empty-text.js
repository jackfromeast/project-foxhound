// |reftest| skip-if(!xulRuntime.shell||isDebugBuild) fails -- str_tainted returns false without an exception for an empty text, on which a debug build stops
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// String.tainted of an empty text gives the empty text. It must not end the
// script, as an error that nobody can catch does.

assertEq(evaluate("String.tainted('') + 'after'", {catchTermination: true}), "after");

if (typeof reportCompare === "function")
  reportCompare(true, true);
