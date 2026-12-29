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

// The steps of the first range, which is not handed over as a text, since a call
// with one is a step.
function told([{flow}]) {
    return flow.map(({operation, gap}) => operation + (gap ? "!" : "")).join();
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

// A flow whose operations hold an argument of 2^20 characters each would fill the
// 256 MiB after about 127 of them. The writer keeps its source and its newest
// step, so there is room for the string after it.
function writerLimitTest() {
    const LIMIT = 1 << 20;
    let big = "x".repeat(LIMIT);
    let s = with130Operations({text: String.tainted("abc", "big source"), big});
    let late = String.tainted("late", "late source", big);
    let copy = roundTrip({s, late});
    assertEq(copy.s, "abc", "long flow: string");
    assertEq(told(copy.s.taint), "replace!,big source", "long flow");
    assertEq(copy.s.taint[0].flow[0].arguments[0], "z129", "long flow: the newest step");
    assertEq(copy.s.taint[0].flow[0].arguments[1].length, LIMIT, "long flow: its argument");
    assertEq(copy.s.taint[0].flow[1].source, true, "long flow: source flag");
    assertEq(copy.late.taint[0].flow[0].operation, "late source", "late string");
}

// Flows of half of the 256 MiB are whole. Of later ones the writer keeps the first
// step of each source and the newest step, so no string loses its sources.
function sourcesBeforeStepsTest() {
    const COUNT = 400;
    let big = "x".repeat(1 << 17);
    let texts = Array.from({length: COUNT}, (_, i) => {
        let text = String.tainted("abc", "window.name").replace("z", big).replace("y", big);
        if (i % 10 === 0) {
            text = String.tainted(text, i % 20 ? "fetch.text()" : "location.hash");
        }
        return text.replace("w", big).trim();
    });
    // Written behind a flow that has its newest step in the middle.
    let middle = String.tainted("abc", "window.name").replace("z", big).replace("y", big).replace("w", big);
    let after = middle.trim().normalize();
    let copy = roundTrip([...texts, after, middle]);
    assertEq(told(copy[1].taint), "trim,replace,replace,replace,window.name", "the first flows");
    assertEq(told(copy[10].taint), "trim,replace,fetch.text(),replace,replace,window.name", "one with two sources");
    assertEq(told(copy[COUNT - 1].taint), "trim!,window.name", "the last one");
    assertEq(told(copy[COUNT - 10].taint), "trim!,fetch.text()!,window.name", "the last one with two sources");
    for (let i = 0; i < COUNT; i++) {
        let sources = copy[i].taint[0].flow.filter(({source}) => source).length;
        assertEq(sources, i % 10 === 0 ? 2 : 1, `the sources of ${i}`);
    }
    assertEq(told(copy[COUNT].taint), "normalize!,window.name", "a flow of its own");
    assertEq(told(copy[COUNT + 1].taint), "replace!,window.name", "a step in the middle of it, as the newest one");

    // A message that comes back.
    let again = roundTrip(copy);
    assertEq(again.map((text) => text.taint).map(told).join("\n"), copy.map((text) => text.taint).map(told).join("\n"), "a clone of the clone");
}

// Ranges with one flow share its nodes, also when it is not written whole.
function sharedFlowTest() {
    const RANGES = 5000;
    let big = "x".repeat(1 << 20);
    // More than half of the space, by nodes that have to stay.
    let filler = Array.from({length: 70}, () => String.tainted("fill", "filler source", big));
    let part = String.tainted("part", "location.hash").trim().normalize().trim();
    let text = Array(RANGES).fill(part).join("-");
    assertEq(text.taint.length, RANGES);
    let sizeOf = (value) => serialize(value, [], {scope: "DifferentProcess"}).arraybuffer.byteLength;
    let size = sizeOf([...filler, text]) - sizeOf(filler);
    gc();
    // A range takes 24 bytes, and a node of its own would take more than 200.
    assertEq(size < 30 * RANGES + text.length + 2000, true, `${size} bytes`);
    let {taint} = roundTrip([...filler, text]).at(-1);
    assertEq(taint.length, RANGES);
    assertEq(told([taint[0]]), "Array.join!,location.hash");
    assertEq(told([taint.at(-1)]), "Array.join!,location.hash");
}

// A string whose newest node does not fit ends at the newest node of its flow that
// does. Strings further along that flow or on a branch off it have a gap there,
// also when that newest node is written by the walk that finds the gap. The writer
// remembers all nodes, so that it walks them once rather than once per string.
// This guards what is written, which is the same without that memory, not the
// time it saves.
function writerSharedCutTest() {
    const LIMIT = 1 << 20;
    let big = "x".repeat(LIMIT);
    let root = String.tainted("abc", "chain source");
    // Each operation with |big| is charged a little over 2 MiB. 127 of the
    // filler's fit after the root, and what remains, about 2 MiB, takes neither
    // the node of |cut| nor that of |huge|, only small nodes and ranges.
    let filler = Array.from({length: 130}, () => String.tainted("fill", "filler source", big));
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
    assertEq(copy.cut, "abc", "string at the cut");
    assertEq(JSON.stringify(copy.cut.taint), rootTaint, "string at the cut: ends at its root");
    let strings = [["string after the cut", [copy.s], "abc", "chain source"],
                   ["string along the cut flow", copy.along, "abc", "chain source"],
                   ["branch", copy.branches, "abc", "chain source"],
                   ["end of the second chain", [copy.secondTail], "def", "second chain source"],
                   ["branch of the second chain", copy.secondBranches, "def", "second chain source"]];
    for (let [what, list, value, source] of strings) {
        for (let i = 0; i < list.length; i++) {
            assertEq(list[i], value, `${what} ${i}: string`);
            assertEq(told(list[i].taint), `substring!,${source}`, `${what} ${i}: a gap after its root`);
        }
    }
    assertEq(copy.small.taint[0].flow[0].operation, "small source", "a later flow of its own fits");
    assertNotTainted(copy.huge);
    for (let i = 0; i < copy.hugeBranches.length; i++) {
        assertNotTainted(copy.hugeBranches[i]);
    }
}

// The brace of an object hides its names that are inputs, and an origin hides a
// text that a page only compares. A range without room for the step that hides is
// left out, since it would show them.
function hiddenFlowTest() {
    setInputObjectsEnabled(true);
    // What the reader charges for ranges. A call with their text would be a step.
    let chargeOf = (taint) => taint.reduce((sum, {flow}) => sum + RANGE_COST +
        flow.reduce((nodes, {operation, location, arguments: args}) => nodes + NODE_COST + operation.length +
            2 * (location.filename.length + location.function.length) +
            args.reduce((all, arg) => all + ARGUMENT_COST + 2 * arg.length, 0), 0), 0);
    // Empty arguments are charged much more than they take.
    let empty = Array(MAX_ARGUMENTS - 1).fill("");
    let filler = [];
    let room = MAX_BYTES;
    while (room > 200000) {
        let text = String.tainted("fill", "filler source", ...empty);
        filler.push(text);
        room -= chargeOf(text.taint);
    }
    // A clone of |text| behind others that leave |left| bytes.
    let cloneWith = (left, {text}) => {
        let last = String.tainted("last", "last source", "");
        last = String.tainted("last", "last source", "x".repeat((room - left - chargeOf(last.taint)) >> 1));
        return roundTrip([...filler, last, text]).at(-1);
    };

    // With so many names the text of each is found by its place in the object, and
    // the brace has what they share.
    let names = Array.from({length: 300}, (_, i) => [String.tainted("n" + i, "location.hash").trim(), 1]);
    let object = JSON.stringify(Object.fromEntries(names));
    let origin = String.tainted(String.tainted("text", "element.attribute"), "MessageEvent.origin");
    assertEq(object.taint[0].begin, 2, "no mark on the brace");
    assertEq(cloneWith(5000, {text: origin}).taint[0].flow.length, 2, "an origin with room");
    let most = Math.max(chargeOf([object.taint[0]]), chargeOf(origin.taint));
    // The steps that hide are charged more than 256 bytes, so some |left| ends in
    // front of each.
    for (let left = 100; left < most + 400; left += 200) {
        let copy = cloneWith(left, {text: object});
        assertEq(copy.taint.some(({begin}) => begin === 0), false, `the brace with ${left} bytes`);
        copy = cloneWith(left, {text: origin});
        assertEq(copy.taint.every(({flow}) => flow.some(({operation}) => operation === "MessageEvent.origin")), true,
                 `the origin with ${left} bytes`);
    }
    setInputObjectsEnabled(false);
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
sourcesBeforeStepsTest();
gc();
sharedFlowTest();
gc();
writerSharedCutTest();
gc();
hiddenFlowTest();

if (typeof reportCompare === 'function')
  reportCompare(true, true);
