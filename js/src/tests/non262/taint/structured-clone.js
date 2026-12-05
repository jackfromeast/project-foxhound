// Structured clone keeps the taint of strings and String objects, the clone
// shares the taint nodes that the original flows share, and a malformed taint
// record makes the read fail without crashing.

const SCOPES = ["SameProcess", "DifferentProcess", "DifferentProcessForIndexedDB"];
const SCTAG_STRING = 0xFFFF0004;
const SCTAG_STRING_TAINT = 0xFFFF7F00;

function roundTrip(value, scope) {
    return deserialize(serialize(value, [], {scope}), {scope});
}

// The strings come wrapped in an object because passing a tainted string to a
// function adds an operation with its argument position to its flow.
function assertSameTaint({actual, expected}, what) {
    assertEq(actual, expected, what + ": string");
    assertEq(JSON.stringify(actual.taint), JSON.stringify(expected.taint), what + ": taint");
}

function taintedStrings() {
    let flowed = taint("hello tainted world").substring(6, 13).toUpperCase();
    return {
        latin1: taint("<img src=x onerror=alert(1)>"),
        twoByte: taint("☃ snow ☃"),
        single: taint("x"),
        long: taint("abcdefghij".repeat(1000)),
        flowed,
        multiRange: "a" + taint("bc") + "de" + String.tainted("fg", "other source") + "h",
        withArguments: String.tainted("abc", "custom source", "first", "second"),
    };
}

function structuredCloneRoundTripTest() {
    for (let scope of SCOPES) {
        for (let [name, str] of Object.entries(taintedStrings())) {
            assertTainted(str);
            assertSameTaint({actual: roundTrip(str, scope), expected: str}, `${scope} ${name}`);

            let object = roundTrip(new String(str), scope);
            assertEq(typeof object, "object", `${scope} ${name} String object`);
            assertSameTaint({actual: object.valueOf(), expected: str}, `${scope} ${name} String object`);
        }
    }
}

function structuredCloneNestedTest() {
    let s = taint("payload");
    let exclaimed = s + "!";
    let object = new String(s);
    let value = {
        s,
        nested: {deeper: [s, "untainted", exclaimed]},
        map: new Map([["key", s]]),
        object,
        sameObject: object,
        error: new Error(s),
    };
    for (let scope of SCOPES) {
        let copy = roundTrip(value, scope);
        assertSameTaint({actual: copy.s, expected: s}, `${scope} property`);
        assertSameTaint({actual: copy.nested.deeper[0], expected: s}, `${scope} array element`);
        assertNotTainted(copy.nested.deeper[1]);
        assertSameTaint({actual: copy.nested.deeper[2], expected: exclaimed}, `${scope} concatenation`);
        assertSameTaint({actual: copy.map.get("key"), expected: s}, `${scope} Map value`);
        assertSameTaint({actual: copy.object.valueOf(), expected: s}, `${scope} String object`);
        assertEq(copy.sameObject, copy.object, `${scope} String object back reference`);
        assertEq(copy.error.message, "payload", `${scope} Error message`);
    }
}

function structuredCloneUntaintedTest() {
    let value = {a: "plain", b: ["also plain"], c: new String("object")};
    for (let scope of SCOPES) {
        let copy = roundTrip(value, scope);
        assertNotTainted(copy.a);
        assertNotTainted(copy.b[0]);
        assertNotTainted(copy.c.valueOf());
    }
}

function byteLength(value) {
    return serialize(value, [], {scope: "DifferentProcess"}).arraybuffer.byteLength;
}

function withOperations(str, count) {
    for (let i = 0; i < count; i++) {
        str = str.substring(0, str.length);
    }
    return str;
}

// A node is written once per buffer, so a second string with the same flow
// costs its ranges only, and a string derived from it costs one more node.
function sharedFlowTest() {
    let s = withOperations(taint("payload"), 50);
    let derived = s + "!";
    let copy = roundTrip({a: s, b: s, derived}, "DifferentProcess");
    assertSameTaint({actual: copy.a, expected: s}, "first string");
    assertSameTaint({actual: copy.b, expected: s}, "second string with the same flow");
    assertSameTaint({actual: copy.derived, expected: derived}, "derived string");

    let one = byteLength({a: s}) - byteLength({a: "payload"});
    let two = byteLength({a: s, b: s}) - byteLength({a: "payload", b: "payload"});
    let three = byteLength({a: s, b: s, derived}) -
                byteLength({a: "payload", b: "payload", derived: "payload!"});
    assertEq(two - one < one / 50, true, `same flow: ${one} then ${two} bytes of taint`);
    assertEq(three - two < one / 10, true, `derived flow: ${two} then ${three} bytes of taint`);

    // Both ranges of one string share the flow as well.
    let twice = s + "-" + s;
    assertSameTaint({actual: roundTrip({twice}, "DifferentProcess").twice, expected: twice},
                    "two ranges with one flow");
    assertEq(byteLength({twice}) - byteLength({twice: String(twice)}) < one + 100, true,
             "two ranges with one flow: size");
}

// Nothing limits the length of a flow, the number of ranges or the number of
// arguments. A string inside the record is cut at 2^20 characters.
function largeTaintTest() {
    let long = withOperations(taint("payload"), 5000);
    assertEq(long.taint[0].flow.length > 5000, true, "long flow");
    assertSameTaint({actual: roundTrip({long}, "DifferentProcess").long, expected: long}, "long flow");

    let parts = [];
    for (let i = 0; i < 2000; i++) {
        parts.push(String.tainted("ab", "source " + (i % 7)), "-");
    }
    let ranges = parts.join("");
    assertEq(ranges.taint.length, 2000, "many ranges");
    assertSameTaint({actual: roundTrip({ranges}, "DifferentProcess").ranges, expected: ranges}, "many ranges");

    let manyArguments = String.tainted("abc", "source", ...Array(1500).fill("argument"));
    assertSameTaint({actual: roundTrip({manyArguments}, "DifferentProcess").manyArguments,
                     expected: manyArguments}, "many arguments");

    const LIMIT = 1 << 20;
    let longArgument = String.tainted("abc", "source", "x".repeat(LIMIT + 5));
    assertEq(longArgument.taint[0].flow[0].arguments[1].length, LIMIT + 5, "long argument");
    let copy = roundTrip({longArgument}, "DifferentProcess").longArgument;
    assertEq(copy, "abc", "long argument: string");
    assertEq(copy.taint[0].flow[0].operation, "source", "long argument: operation");
    assertEq(copy.taint[0].flow[0].arguments[1], "x".repeat(LIMIT), "long argument: cut at the limit");
}

// The 32-bit words of a clone buffer, and the word index of the tag of the
// first pair with the given tag after the tag at `from`. A pair is a 64-bit
// word whose low half is the data and high half the tag.
function words(buffer) {
    return new Uint32Array(buffer.arraybuffer);
}

function findTag(w, tag, from = -1) {
    for (let i = from + 2; i < w.length; i += 2) {
        if (w[i] === tag) {
            return i;
        }
    }
    throw new Error("tag not found");
}

function readError(w) {
    let buffer = serialize("");
    buffer.arraybuffer = w.buffer;
    try {
        deserialize(buffer);
    } catch (e) {
        return String(e);
    }
    return "no error";
}

function assertReadFails(w, reason, what) {
    assertEq(readError(w), `InternalError: bad serialized structured data (${reason})`, what);
}

// For a count that sends the reader into the data that follows, where either
// check can fail first.
function assertReadFailsSomehow(w, what) {
    assertEq(/^InternalError: bad serialized structured data \((taint|truncated)\)$/.test(readError(w)),
             true, `${what}: ${readError(w)}`);
}

function malformedRecordTest() {
    let s = taint("abc");
    let good = words(serialize(s, [], {scope: "DifferentProcess"}));
    let tagIndex = findTag(good, SCTAG_STRING_TAINT);
    let stringIndex = findTag(good, SCTAG_STRING, tagIndex);
    // Layout after the tag pair: node count, then per node the index of its
    // parent plus one and its operation, then per range its bounds and the
    // index of its node. The name of the operation, "manual taint source",
    // takes six words with padding.
    let rangeCount = tagIndex - 1;
    let nodeCount = tagIndex + 1;
    let parentIndex = tagIndex + 3;
    let nameLength = tagIndex + 5;
    let sourceFlag = tagIndex + 13;
    let argumentCount = tagIndex + 15;
    let argumentLength = tagIndex + 17;
    let rangeBounds = stringIndex - 5;
    let rangeNode = stringIndex - 3;
    assertEq(good[rangeCount], 1, "one range");
    assertEq(good[nodeCount], 1, "one node");
    assertEq(good[parentIndex], 0, "no parent");
    assertEq(good[nameLength], "manual taint source".length, "name length");
    assertEq(good[sourceFlag], 1, "source flag");
    assertEq(good[argumentCount], 1, "one argument");
    assertEq(good[argumentLength], 3, "argument length");
    assertEq(good[rangeBounds], 0, "range begin");
    assertEq(good[rangeBounds + 1], 3, "range end");
    assertEq(good[rangeNode], 0, "range node");

    let edit = (index, value) => {
        let w = new Uint32Array(good);
        w[index] = value;
        return w;
    };
    assertReadFails(edit(rangeBounds + 1, 4), "taint", "range past the end of the string");
    assertReadFails(edit(rangeBounds, 3), "taint", "empty range");
    assertReadFails(edit(rangeNode, 1), "taint", "range with a node that was not read");
    assertReadFails(edit(rangeNode + 1, 1), "taint", "node index over 32 bits");
    assertReadFails(edit(rangeCount, 0), "taint", "no range");
    assertReadFails(edit(rangeCount, 2), "taint", "more ranges than written");
    assertReadFails(edit(nodeCount, 0), "taint", "no node");
    assertReadFails(edit(nodeCount, 2), "taint", "more nodes than written");
    assertReadFails(edit(parentIndex, 1), "taint", "node that is its own parent");
    assertReadFails(edit(parentIndex, 2), "taint", "parent that was not read");
    assertReadFails(edit(nameLength, 0x7fffffff), "taint", "name too long");
    assertReadFails(edit(nameLength + 1, 1), "taint", "name length over 32 bits");
    assertReadFails(edit(sourceFlag, 2), "taint", "source flag other than 0 and 1");
    assertReadFails(edit(argumentLength, 0x100001), "taint", "argument too long");
    assertReadFails(edit(stringIndex, SCTAG_STRING_TAINT), "taint", "no string after the taint");
    assertReadFailsSomehow(edit(argumentCount, 0xffffffff), "more arguments than written");
    assertReadFailsSomehow(edit(nodeCount + 1, 0xffffffff), "node count over 32 bits");
    assertReadFailsSomehow(edit(argumentCount + 1, 0xffffffff), "argument count over 32 bits");

    let two = words(serialize("a" + taint("bc") + "d" + taint("ef"), [], {scope: "DifferentProcess"}));
    let twoStringIndex = findTag(two, SCTAG_STRING, findTag(two, SCTAG_STRING_TAINT));
    let overlapping = new Uint32Array(two);
    assertEq(overlapping[twoStringIndex - 5], 4, "second range begin");
    overlapping[twoStringIndex - 5] = 2;
    assertReadFails(overlapping, "taint", "overlapping ranges");

    // The second record of this buffer has no node and refers to the node of
    // the first. A reference past the nodes read so far fails.
    let shared = words(serialize([s, s], [], {scope: "DifferentProcess"}));
    let secondTag = findTag(shared, SCTAG_STRING_TAINT, findTag(shared, SCTAG_STRING_TAINT));
    assertEq(shared[secondTag + 1], 0, "second record: no new node");
    assertEq(shared[secondTag + 5], 0, "second record: node of the first record");
    let forward = new Uint32Array(shared);
    forward[secondTag + 5] = 1;
    assertReadFails(forward, "taint", "second record with a node that was not read");

    // A buffer cut anywhere inside the taint record fails as well.
    for (let end = tagIndex + 1; end < stringIndex; end += 2) {
        assertReadFails(good.slice(0, end), "truncated", `buffer cut after word ${end}`);
    }

    // The unmodified buffer still reads.
    let buffer = serialize("");
    buffer.arraybuffer = good.buffer;
    assertSameTaint({actual: deserialize(buffer), expected: s}, "unmodified buffer");
}

runTaintTest(structuredCloneRoundTripTest);
runTaintTest(structuredCloneNestedTest);
runTaintTest(structuredCloneUntaintedTest);
runTaintTest(sharedFlowTest);
// Runs once: its strings are large, and the serializer is C++ in every tier.
largeTaintTest();
runTaintTest(malformedRecordTest);

if (typeof reportCompare === 'function')
  reportCompare(true, true);
