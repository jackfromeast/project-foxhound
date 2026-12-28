gczeal(0);

var ex;
function makeExtensibleStrFrom() {
    strstrstr;
}
a = makeExtensibleStrFrom;
b = newDependentString(a, 0, 50, { tenured: false })
// Foxhound: the whole of a text is a new string, since a copy has marks of its
// own. So c is not b, and can be in another heap.
c = newDependentString(b, 0, { tenured: true })
assertEq(c, b);
