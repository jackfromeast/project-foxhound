// |reftest| fails -- charCodeAt returns a number, and numbers carry no taint (taint/docs/CharCodeDecoding.md)

// Taint must survive decoding through character codes, as in hand-written
// base64 and percent decoders. Both cases pass once numbers carry taint.

function fromCharCodeTest() {
    let s = taint("<img src=x onerror=alert(1)>");
    let decoded = String.fromCharCode(...[...s].map(c => c.charCodeAt(0)));
    assertEq(decoded, "<img src=x onerror=alert(1)>");
    assertFullTainted(decoded);
}

function percentEscapesTest() {
    let s = taint("<img src=x onerror=alert(1)>");
    let escaped = [...s].map(c => "%" + c.charCodeAt(0).toString(16).padStart(2, "0")).join("");
    let decoded = decodeURIComponent(escaped);
    assertEq(decoded, "<img src=x onerror=alert(1)>");
    assertFullTainted(decoded);
}

runTaintTest(fromCharCodeTest);
runTaintTest(percentEscapesTest);

if (typeof reportCompare === 'function')
  reportCompare(true, true);
