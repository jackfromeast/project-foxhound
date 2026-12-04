# Character-code decoding

Foxhound loses the taint of a string that a script decodes through character codes. `js/src/tests/non262/taint/charcode-decoding.js` describes the expected behaviour and is marked as a known failure until Foxhound can taint numbers.

## Problem

Taint lives on strings only: a `JSString` holds a `StringTaint`, and a number holds nothing. `String.prototype.charCodeAt` and `codePointAt` return numbers, so every string built from them is untainted:

1. `String.fromCharCode(...codes)` and `String.fromCodePoint(...codes)`.
2. `code.toString(16)`, `"%" + code` and template literals over a code.
3. Percent escapes built from codes and decoded with `decodeURIComponent`.

Libraries decode this way. jwt-decode 4.0.0 decodes the payload of a token with `atob`, which keeps the taint, and then percent-escapes each character in `b64DecodeUnicode`:

```js
decodeURIComponent(atob(str).replace(/(.)/g, (m, p) => {
  let code = p.charCodeAt(0).toString(16).toUpperCase();
  if (code.length < 2) code = "0" + code;
  return "%" + code;
}));
```

The callback returns an untainted escape for every character, so the decoded payload is untainted. A token taken from `location.search` and decoded this way reaches `innerHTML` without a report. On `main` at b6e597d (Firefox 153.0), none of 10 runs reported while the payload ran in all of them, with playwright-core 1.58.2, 1.61.0 and 1.62.0. `atob`, `decodeURIComponent` and `JSON.parse` alone keep the taint.

## Options

### Option 1. Tainted numbers

Primitaint, the upstream work on tainted primitives, lets numbers carry taint, so `charCodeAt` can return a tainted number that `fromCharCode` and `toString` turn back into a tainted string. That covers all the patterns above. Upstream plans to merge it within about a year (`SAP/project-foxhound#408`). The plan turns the taint flow from a list into a graph, which changes what consumers of taint reports read, and it includes a rebase on a recent release, a correctness validation and performance work, the JITs included.

### Option 2. A heuristic for replace callbacks

When `String.prototype.replace` or `replaceAll` calls a function, and the match is tainted but the returned replacement is not, the replacement could take the flow of the match plus a `replace callback` operation. That would cover jwt-decode and other per-character transforms that go through `replace`, without tainted numbers. It would not cover `fromCharCode` loops. It would also taint replacements that do not depend on the match, so it could add reports for constant output, and it would need a pref and a measurement of the reports it adds on real pages.

### Option 3. Recognizing known decoders

Matching the source or the shape of known decoders is brittle and is not considered further.

## Status

Foxhound implements none of these options. When tainted numbers or the heuristic land, the known failing test passes, `./mach jstests` prints `TEST-UNEXPECTED-PASS` for it, and its `fails` annotation has to go.
