function strEscapeTest() {
    var str = randomMultiTaintedString(20) + randomMultiTaintedStringWithEscapables(20);

    var encodedStr = escape(str);
    // NB: We need to keep the asserts in this order, otherwise
    //     the "assertLastTaintOperationEquals" will appear in
    //     the taint operation list!
    assertLastTaintOperationEquals(encodedStr, 'escape');
    assertTainted(encodedStr);
    assertNotHasTaintOperation(str, 'escape');

    var decodedStr = unescape(encodedStr);
    assertLastTaintOperationEquals(decodedStr, 'unescape');
    assertEq(decodedStr, str);
    assertEqualTaint(decodedStr, str);
    assertNotHasTaintOperation(encodedStr, 'unescape');

    // With nothing to escape, escape() used to return its own input and record
    // nothing, and unescape() used to return its input with the operation
    // written onto it.
    var plain = taint('abcdef');
    var escaped = escape(plain);
    assertLastTaintOperationEquals(escaped, 'escape');
    assertFullTainted(escaped);
    assertNotHasTaintOperation(plain, 'escape');

    var unescaped = unescape(plain);
    assertLastTaintOperationEquals(unescaped, 'unescape');
    assertFullTainted(unescaped);
    assertNotHasTaintOperation(plain, 'unescape');
}

// An escape can hold several ranges. Its character takes the first of them, and
// each range behind it stays on its own characters.
function rangesInsideOfAnEscape() {
    const unescaped = (...parts) => {
        const text = unescape(parts.map(part => part.input ? taint(part.input) : part).join(""));
        return text + " " + text.taint.map(
            range => `${range.begin}-${range.end} ${range.flow.at(-1).arguments[0]}`).join(", ");
    };
    const each = Array.from("ab%41cd", input => ({input}));
    assertEq(unescaped(...each), "abAcd 0-1 a, 1-2 b, 2-3 %, 3-4 c, 4-5 d");
    assertEq(unescaped({input: "ab%"}, {input: "41cd"}), "abAcd 0-3 ab%, 3-5 41cd");
    assertEq(unescaped("a%4", {input: "1"}, "b", {input: "c"}), "aAbc 1-2 1, 3-4 c");
    assertEq(unescaped({input: "%u"}, "00", {input: "41"}, "z", {input: "q"}), "Azq 0-1 %u, 2-3 q");
}

runTaintTest(strEscapeTest);
rangesInsideOfAnEscape();

if (typeof reportCompare === "function")
  reportCompare(true, true);
