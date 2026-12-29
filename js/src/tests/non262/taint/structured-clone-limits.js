// |reftest| skip-if(!xulRuntime.shell) -- needs serialize
// The taint records of a clone buffer are limited, so that a hostile buffer
// fails the read instead of making the reader allocate without bound: at most
// 1024 arguments per operation, and at most 256 MiB that the reader charges for
// the records of one buffer (256 bytes per node, 48 per range and per argument,
// 2 per character). The writer stays within the same limits, so a clone of any
// taint reads back.

const SCTAG_HEADER = 0xFFF10000;
const SCTAG_STRING = 0xFFFF0004;
const SCTAG_STRING_TAINT = 0xFFFF7F00;
const DIFFERENT_PROCESS = 2;

const MAX_ARGUMENTS = 1024;
const MAX_BYTES = 2 ** 28;
const NODE_COST = 256;
const RANGE_COST = 48;
const ARGUMENT_COST = 48;

// 32-bit words of a node whose operation has an empty name, no arguments and
// an empty location: the index of its parent, the name length, the source
// flag, the argument count, the file and function name lengths, two positions,
// the start line, each as a 64-bit word, and the 16-byte script hash.
const EMPTY_NODE_WORDS = 22;
const ARGUMENT_COUNT_WORD = 6;

// A buffer holding the Latin-1 string "a" behind a taint record with |nodes|
// root nodes of |nodeWords| words each, filled in by |fillNode|, and one range
// [0, 1) on the last node. Every word the record declares is in the buffer.
function bufferWithNodes(nodes, nodeWords, fillNode) {
    let w = new Uint32Array(6 + nodes * nodeWords + 8);
    let i = 0;
    w[i++] = DIFFERENT_PROCESS;
    w[i++] = SCTAG_HEADER;
    w[i++] = 1;
    w[i++] = SCTAG_STRING_TAINT;
    w[i++] = nodes;
    w[i++] = 0;
    for (let n = 0; n < nodes; n++) {
        if (fillNode) {
            fillNode(w, i);
        }
        i += nodeWords;
    }
    w[i++] = 0;
    w[i++] = 1;
    w[i++] = nodes - 1;
    w[i++] = 0;
    w[i++] = 0x80000001;
    w[i++] = SCTAG_STRING;
    w[i++] = "a".charCodeAt(0);
    w[i++] = 0;
    assertEq(i, w.length, "buffer layout");
    return w;
}

function withArguments(count) {
    return (w, i) => { w[i + ARGUMENT_COUNT_WORD] = count; };
}

function read(w) {
    let buffer = serialize("", [], {scope: "DifferentProcess"});
    buffer.arraybuffer = w.buffer;
    return deserialize(buffer, {scope: "DifferentProcess"});
}

function readError(w) {
    try {
        read(w);
    } catch (e) {
        return String(e);
    }
    return "no error";
}

function assertReadFails(w, what) {
    assertEq(readError(w), "InternalError: bad serialized structured data (taint)", what);
}

function roundTrip(value) {
    return deserialize(serialize(value, [], {scope: "DifferentProcess"}), {scope: "DifferentProcess"});
}

function argumentLimitTest() {
    let manyArguments = String.tainted("abc", "source", ...Array(1500).fill("argument"));
    let original = manyArguments.taint[0].flow[0];
    assertEq(original.arguments.length, 1501, "1501 arguments");
    let copy = roundTrip({manyArguments}).manyArguments.taint[0].flow[0];
    assertEq(copy.operation, "source", "many arguments: operation");
    assertEq(JSON.stringify(copy.arguments), JSON.stringify(original.arguments.slice(0, MAX_ARGUMENTS)),
             "the writer keeps the first 1024 arguments");

    let copyOf = (count) => read(bufferWithNodes(1, EMPTY_NODE_WORDS + 2 * count, withArguments(count)));
    assertEq(copyOf(MAX_ARGUMENTS).taint[0].flow[0].arguments.length, MAX_ARGUMENTS, "1024 arguments read");
    assertReadFails(bufferWithNodes(1, EMPTY_NODE_WORDS + 2 * (MAX_ARGUMENTS + 1), withArguments(MAX_ARGUMENTS + 1)),
                    "1025 arguments");
}

// Each node is charged 256 bytes, so with the charge of its range a buffer
// holds at most 2^20 - 1 nodes.
function nodeLimitTest() {
    let most = MAX_BYTES / NODE_COST - 1;
    let copy = read(bufferWithNodes(most, EMPTY_NODE_WORDS));
    assertEq(copy, "a", "2^20 - 1 nodes: string");
    assertEq(copy.taint.length, 1, "2^20 - 1 nodes: range");
    assertEq(copy.taint[0].flow.length, 1, "2^20 - 1 nodes: flow");
    assertReadFails(bufferWithNodes(most + 1, EMPTY_NODE_WORDS), "2^20 nodes");
    assertReadFails(bufferWithNodes(most + 2, EMPTY_NODE_WORDS), "2^20 + 1 nodes");
}

// An empty argument takes 8 bytes of the buffer but a string object in the
// reader, so a buffer of empty arguments would make the reader allocate four
// times its size. The charges stop it at 256 MiB.
function argumentChargeTest() {
    let perNode = NODE_COST + MAX_ARGUMENTS * ARGUMENT_COST;
    let most = Math.floor((MAX_BYTES - RANGE_COST) / perNode);
    let words = EMPTY_NODE_WORDS + 2 * MAX_ARGUMENTS;
    let copy = read(bufferWithNodes(most, words, withArguments(MAX_ARGUMENTS)));
    assertEq(copy.taint[0].flow[0].arguments.length, MAX_ARGUMENTS, `${most} nodes of 1024 arguments read`);
    copy = null;
    assertReadFails(bufferWithNodes(most + 1, words, withArguments(MAX_ARGUMENTS)),
                    `${most + 1} nodes of 1024 arguments`);
}

// Each operation has a line of its own, since a flow keeps only some rounds of a
// loop. The text comes in an object, since a call would be a step as well.
function with130Operations(texts) {
    let lines = Array.from({length: 130}, (_, i) => `o.text = o.text.replace("z${i}", o.big);\n`);
    new Function("o", lines.join(""))(texts);
    return texts.text;
}

// A flow whose operations hold an argument of 2^20 characters each fills the
// 256 MiB after about 127 of them. The writer keeps the oldest operations of
// that flow, so the flow keeps its source, and leaves out the range of a
// string after it whose flow has no node that fits.
function writerLimitTest() {
    const LIMIT = 1 << 20;
    let big = "x".repeat(LIMIT);
    let s = with130Operations({text: String.tainted("abc", "big source"), big});
    let late = String.tainted("late", "late source", big);
    let buffer = serialize({s, late}, [], {scope: "DifferentProcess"});
    s = late = null;
    gc();
    let copy = deserialize(buffer, {scope: "DifferentProcess"});
    buffer = null;
    gc();

    assertEq(copy.s, "abc", "long flow: string");
    let flow = copy.s.taint[0].flow;
    assertEq(flow.length > 100 && flow.length < 131, true, `long flow: ${flow.length} of 131 operations`);
    let kept = flow.length - 1;
    assertEq(flow[flow.length - 1].operation, "big source", "long flow: source");
    assertEq(flow[flow.length - 1].source, true, "long flow: source flag");
    for (let i = 0; i < kept; i++) {
        let operation = flow[kept - 1 - i];
        assertEq(operation.operation, "replace", `long flow: operation ${i}`);
        assertEq(operation.arguments[0], "z" + i, `long flow: the oldest operations, ${i}`);
        assertEq(operation.arguments[1].length, LIMIT, `long flow: argument ${i}`);
    }
    assertEq(copy.late, "late", "late string");
    assertNotTainted(copy.late);
}

// Strings whose flows reach a node that does not fit are cut at the newest
// node of their flow that fits, whether they end at that node, further along
// the flow or on a branch off it, and also when that newest node is written by
// the walk that finds the cut. The writer remembers the nodes that do not fit,
// so that it walks them once rather than once per string. This guards what is
// written, which is the same without that memory, not the time it saves.
function writerSharedCutTest() {
    const LIMIT = 1 << 20;
    let big = "x".repeat(LIMIT);
    let root = String.tainted("abc", "chain source");
    // Each operation with |big| is charged a little over 2 MiB. 127 of the
    // filler's fit after the root, and what remains, less than 2 MiB, takes
    // neither the node of |cut| nor that of |huge|, only small nodes and ranges.
    let filler = String.tainted("fill", "filler source");
    filler = with130Operations({text: filler, big});
    let cut = root.replace("z", big);
    let s = cut;
    let along = [];
    for (let i = 0; i < 20000; i++) {
        s = s.substring(0, 3);
        if (i % 5000 === 0) {
            along.push(s);
        }
    }
    let branches = [];
    for (let i = 0; i < 1000; i++) {
        branches.push(s.substring(0, 3));
    }
    // Nothing writes this root before the walk of its first branch, which
    // writes it and stops at the next node, so every later branch must be cut
    // at the root that walk wrote.
    let second = String.tainted("def", "second chain source");
    let secondTail = second.replace("z", big);
    for (let i = 0; i < 5000; i++) {
        secondTail = secondTail.substring(0, 3);
    }
    let secondBranches = [];
    for (let i = 0; i < 300; i++) {
        secondBranches.push(secondTail.substring(0, 3));
    }
    let small = String.tainted("small", "small source");
    let huge = String.tainted("huge", "huge source", big);
    let hugeBranches = [];
    for (let i = 0; i < 100; i++) {
        hugeBranches.push(huge.substring(0, 4));
    }
    let buffer = serialize({root, filler, branches, s, along, cut, secondBranches, secondTail, second,
                            small, huge, hugeBranches}, [], {scope: "DifferentProcess"});
    big = root = filler = cut = s = along = branches = small = huge = hugeBranches = null;
    second = secondTail = secondBranches = null;
    gc();
    let copy = deserialize(buffer, {scope: "DifferentProcess"});
    buffer = null;
    gc();

    assertEq(copy.root.taint[0].flow.length, 1, "root: its own flow");
    assertEq(copy.along.length, 4, "strings along the cut flow");
    assertEq(copy.branches.length, 1000, "branches");
    assertEq(copy.hugeBranches.length, 100, "branches of the huge string");
    assertEq(copy.second.taint[0].flow.length, 1, "second root: its own flow");
    assertEq(copy.secondBranches.length, 300, "branches of the second chain");
    let rootTaint = JSON.stringify(copy.root.taint);
    let secondTaint = JSON.stringify(copy.second.taint);
    let strings = [["string at the cut", [copy.cut], "abc", rootTaint],
                   ["string after the cut", [copy.s], "abc", rootTaint],
                   ["string along the cut flow", copy.along, "abc", rootTaint],
                   ["branch", copy.branches, "abc", rootTaint],
                   ["end of the second chain", [copy.secondTail], "def", secondTaint],
                   ["branch of the second chain", copy.secondBranches, "def", secondTaint]];
    for (let [what, list, value, expected] of strings) {
        for (let i = 0; i < list.length; i++) {
            assertEq(list[i], value, `${what} ${i}: string`);
            assertEq(JSON.stringify(list[i].taint), expected, `${what} ${i}: cut after its root`);
        }
    }
    assertEq(copy.small.taint[0].flow[0].operation, "small source", "a later flow of its own fits");
    assertNotTainted(copy.huge);
    for (let i = 0; i < copy.hugeBranches.length; i++) {
        assertNotTainted(copy.hugeBranches[i]);
    }
}

// Run once: the buffers are large, and the reader and writer are C++ in every
// tier.
argumentLimitTest();
nodeLimitTest();
gc();
argumentChargeTest();
gc();
writerLimitTest();
gc();
writerSharedCutTest();

if (typeof reportCompare === 'function')
  reportCompare(true, true);
