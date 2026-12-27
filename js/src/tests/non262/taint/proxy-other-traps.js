/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The other traps, and the get trap of a prototype, still get the text of a
// tainted key without its taint. This list is what is known to be wrong. When
// one of them gets the taint, move it into proxy-get-trap.js.

// Whether the first trap that runs gets the taint of the key.
function getsTaint(run) {
  let seen;
  run(new Proxy({}, new Proxy({}, {
    get(_, trap) {
      return (target, key, ...rest) => {
        seen ??= key.taint.length > 0;
        return Reflect[trap](target, key, ...rest);
      };
    },
  })));
  return seen;
}

function otherTrapsTest() {
  const key = taint("home");
  const LOST = {
    "has": proxy => key in proxy,
    "set": proxy => { proxy[key] = 1; },
    "deleteProperty": proxy => delete proxy[key],
    "getOwnPropertyDescriptor": proxy => Object.hasOwn(proxy, key),
    "defineProperty": proxy => Object.defineProperty(proxy, key, {}),
    "a proxy as prototype": proxy => Object.create(proxy)[key],
  };
  for (const [name, run] of Object.entries(LOST)) {
    assertEq(getsTaint(run), false, name);
  }
  assertEq(getsTaint(proxy => proxy[key]), true, "get");
  assertEq(getsTaint(proxy => Reflect.get(proxy, key)), true, "Reflect.get");
}

runTaintTest(otherTrapsTest);

if (typeof reportCompare === "function")
  reportCompare(true, true);
