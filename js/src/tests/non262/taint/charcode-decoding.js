// |reftest| fails -- charCodeAt returns a number, and numbers carry no taint (taint/docs/CharCodeDecoding.md)

// Taint must survive decoding through character codes, as in hand-written
// base64 and percent decoders. Today every case below loses it.

// The percent-escaping step of b64DecodeUnicode in jwt-decode 4.0.0 (MIT),
// build/esm/index.js, verbatim. The library applies it to the output of atob,
// which keeps the taint and which the JS shell does not have.
function percentDecodeLikeJwtDecode(binary) {
    return decodeURIComponent(binary.replace(/(.)/g, (m, p) => {
        let code = p.charCodeAt(0).toString(16).toUpperCase();
        if (code.length < 2) code = "0" + code;
        return "%" + code;
    }));
}

function fromCharCodeTest() {
    let s = taint("<img src=x onerror=alert(1)>");
    let decoded = String.fromCharCode(...[...s].map(c => c.charCodeAt(0)));
    assertEq(decoded, "<img src=x onerror=alert(1)>");
    assertTainted(decoded);
}

function percentEscapesTest() {
    let s = taint("<img src=x onerror=alert(1)>");
    let escaped = [...s].map(c => "%" + c.charCodeAt(0).toString(16).padStart(2, "0")).join("");
    let decoded = decodeURIComponent(escaped);
    assertEq(decoded, "<img src=x onerror=alert(1)>");
    assertTainted(decoded);
}

function jwtDecodeTest() {
    let binary = taint('{"name":"<img src=x onerror=alert(1)>"}');
    let name = JSON.parse(percentDecodeLikeJwtDecode(binary)).name;
    assertEq(name, "<img src=x onerror=alert(1)>");
    assertTainted(name);
}

runTaintTest(fromCharCodeTest);
runTaintTest(percentEscapesTest);
runTaintTest(jwtDecodeTest);

if (typeof reportCompare === 'function')
  reportCompare(true, true);
