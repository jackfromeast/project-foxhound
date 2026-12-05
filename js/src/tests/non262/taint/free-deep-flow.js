// Freeing a string whose flow has half a million operations must not overflow
// the stack. Each operation is a node that holds a reference to the previous
// one.

function freeDeepFlowTest() {
    let s = taint("abcdefgh");
    for (let i = 0; i < 500000; i++) {
        s = s.substring(0, 8);
    }
    assertEq(s.taint[0].flow.length, 500001, "flow length");
    s = null;
    gc();
}

// Runs once: the flow is large, and freeing it is C++ in every tier.
freeDeepFlowTest();

if (typeof reportCompare === 'function')
  reportCompare(true, true);
