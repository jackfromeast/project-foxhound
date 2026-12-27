# Character-code decoding

Foxhound loses the taint of a string that a script decodes through character codes. Two jstests in `js/src/tests/non262/taint/` describe the expected behaviour, one for each fix below, and are marked as known failures. `charcode-decoding-numbers.js` fails until Foxhound can taint numbers (Option 1). `charcode-decoding-replace.js` fails until Foxhound can taint numbers or has the replace heuristic (Option 2).

## Problem

Taint lives on strings only: a `JSString` holds a `StringTaint`, and a number holds nothing. `String.prototype.charCodeAt` and `codePointAt` return numbers, so every string built from them is untainted:

1. `String.fromCharCode(...codes)` and `String.fromCodePoint(...codes)`.
2. `code.toString(16)`, `"%" + code` and template literals over a code.
3. Percent escapes built from codes and decoded with `decodeURIComponent`.

Libraries decode this way. jwt-decode 4.0.0 decodes the payload of a token with `atob`, which keeps the taint, and then percent-escapes each character in `b64DecodeUnicode`. The function below is from its `build/esm/index.js`, Copyright (c) 2015 Auth0, Inc., under the MIT License, whose full notice is in `charcode-decoding-replace.js`:

```js
function b64DecodeUnicode(str) {
    return decodeURIComponent(atob(str).replace(/(.)/g, (m, p) => {
        let code = p.charCodeAt(0).toString(16).toUpperCase();
        if (code.length < 2) {
            code = "0" + code;
        }
        return "%" + code;
    }));
}
```

The callback returns an untainted escape for every character, so the decoded payload is untainted. A token taken from `location.search` and decoded this way reaches `innerHTML` without a report. On `main` at b6e597d (Firefox 153.0), none of 10 runs reported while the payload ran in all of them, with playwright-core 1.58.2, 1.61.0 and 1.62.0. `atob`, `decodeURIComponent` and `JSON.parse` alone keep the taint.

Other common decoders lose the taint as well, and need more than tainted character codes. They are open cases, and no test covers them:

1. Base64 decoders that look each character up in an alphabet with `alphabet.indexOf(c)`. The number depends on the character through a lookup, not through its value.
2. Hex decoders that build each character with `String.fromCharCode(parseInt(h, 16))`. The number comes from `parseInt`.

The base64 to UTF-8 idiom of MDN's `Window.btoa()` page, `new TextDecoder().decode(Uint8Array.from(atob(s), (m) => m.codePointAt(0)))`, keeps the taint. The main thread remembers the last 32 tainted texts of at most 1 MiB that `atob` or `TextEncoder.encode` turned into bytes, and `TextDecoder.decode` gives each character the taint that it had there. Its bytes, at least four of them, have to lie within those of one such text. This holds for UTF-8 and for encodings with one byte for each character. In another encoding, or when the bytes are no UTF-8, the whole decoded text is tainted.

In the JS shell of `main` at b6e597d, a base64 decoder built on `alphabet.indexOf` and a hex decoder built on `parseInt` return the right string from a tainted input, without taint.

## Options

### Option 1. Tainted numbers

Primitaint, the upstream work on tainted primitives, lets numbers carry taint, so `charCodeAt` can return a tainted number that `fromCharCode` and `toString` turn back into a tainted string. That covers the strings built from `charCodeAt` and `codePointAt` above, jwt-decode included. It covers the open cases only if Primitaint also taints the results of `indexOf` and `parseInt`.

`SAP/project-foxhound#408`, opened on 27 October 2026 and still open on 5 December 2026, plans to merge Primitaint over the next year, calls that timeline pessimistic, expects it to take at least six to nine months, and says that the merge may fail if the performance is not adequate. The plan in the issue turns the taint flow from a list into a graph, which changes what consumers of taint reports read, and includes a rebase on a recent Foxhound release, a correctness validation, and work on performance and JIT support.

### Option 2. A heuristic for replace callbacks

When `String.prototype.replace` or `replaceAll` calls a function, and the match is tainted but the returned replacement is not, the replacement could take the flow of the match plus a `replace callback` operation. That would cover jwt-decode and other per-character transforms that go through `replace`, without tainted numbers. It would not cover `fromCharCode` loops, or percent escapes built with `map` and `join`. It would also taint replacements that do not depend on the match, so it could add reports for constant output, and it would need a pref and a measurement of the reports it adds on real pages.

### Option 3. Recognizing known decoders

Matching the source or the shape of known decoders is brittle and is not considered further.

## Status

Foxhound implements none of these options. Each test passes on its own once its fix lands. Tainted numbers make both tests pass. The replace heuristic alone makes only `charcode-decoding-replace.js` pass, because the cases of `charcode-decoding-numbers.js` do not go through `replace`. `./mach jstests` then reports the test that passes as fixed (`TEST-UNEXPECTED-PASS` with `--tinderbox`), and its `fails` annotation has to go.
