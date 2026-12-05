// |reftest| fails -- the replace callback builds each escape from charCodeAt, and numbers carry no taint (taint/docs/CharCodeDecoding.md)

// Taint must survive a replace callback that rebuilds each character of a
// tainted match, as jwt-decode does. The case passes once numbers carry taint,
// or once the replacement of a tainted match takes the match's taint.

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

function jwtDecodeTest() {
    let binary = taint('{"name":"<img src=x onerror=alert(1)>"}');
    let name = JSON.parse(percentDecodeLikeJwtDecode(binary)).name;
    assertEq(name, "<img src=x onerror=alert(1)>");
    assertTainted(name);
}

runTaintTest(jwtDecodeTest);

if (typeof reportCompare === 'function')
  reportCompare(true, true);
