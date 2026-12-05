// |reftest| fails -- the replace callback builds each escape from charCodeAt, and numbers carry no taint (taint/docs/CharCodeDecoding.md)

// Taint must survive a replace callback that rebuilds each character of a
// tainted match, as jwt-decode does. The case passes once numbers carry taint,
// or once the replacement of a tainted match takes the match's taint.

// Adapted from b64DecodeUnicode in jwt-decode 4.0.0, build/esm/index.js. The
// JS shell has no atob, so the function takes the output of atob, which keeps
// the taint in the browser.
//
// The MIT License (MIT)
//
// Copyright (c) 2015 Auth0, Inc. <support@auth0.com> (http://auth0.com)
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
function percentDecodeLikeJwtDecode(binary) {
    return decodeURIComponent(binary.replace(/(.)/g, (m, p) => {
        let code = p.charCodeAt(0).toString(16).toUpperCase();
        if (code.length < 2) {
            code = "0" + code;
        }
        return "%" + code;
    }));
}

function jwtDecodeTest() {
    let binary = taint('{"name":"<img src=x onerror=alert(1)>"}');
    let name = JSON.parse(percentDecodeLikeJwtDecode(binary)).name;
    assertEq(name, "<img src=x onerror=alert(1)>");
    assertFullTainted(name);
}

runTaintTest(jwtDecodeTest);

if (typeof reportCompare === 'function')
  reportCompare(true, true);
