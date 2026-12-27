// |reftest| fails -- a function is compiled later without the taint of its text (CompileLazyFunctionToStencilMaybeInstantiate), and the parser joins literals without it (FoldAdd)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A literal of tainted code is tainted wherever it stands.

const value = code => (0, eval)(String.tainted(code));

assertTainted(value(`("fxvalue")`));
assertTainted(value(`(function () { return "fxvalue"; })()`));
assertTainted(value(`(function () { return function () { return "fxvalue"; }; })()`)());
assertTainted(value(`("fxvalue" + "fxother")`));

if (typeof reportCompare === "function")
  reportCompare(true, true);
