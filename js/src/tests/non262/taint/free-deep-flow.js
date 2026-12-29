// Freeing a string whose flow has half a million operations must not overflow
// the stack. Each operation is a node that holds a reference to the previous
// one.

function freeDeepFlowTest() {
    // A loop makes no such flow, since it is cut.
    let s = taint("abcdefgh");
    s.taint = [{begin: 0, end: 8, flow: Array(500001).fill({operation: "trim"})}];
    assertEq(s.taint[0].flow.length, 500001, "flow length");
    s = null;
    gc();
}

// Runs once: the flow is large, and freeing it is C++ in every tier.
freeDeepFlowTest();

if (typeof reportCompare === 'function')
  reportCompare(true, true);
