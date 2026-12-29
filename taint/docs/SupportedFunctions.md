# List of supported functions

```
encodeURI
encodeURIComponent
decodeURI
decodeURIComponent
JSON.stringify
JSON.parse
Array.join
escape
unescape
CSS.escape
RegExp.escape
```

and [String functions](https://developer.mozilla.org/en/docs/Web/JavaScript/Reference/Global_Objects/String)

## Base64 and hex

`btoa` and `Uint8Array.toBase64` mark each sign that holds a bit of a tainted byte, and `Uint8Array.toHex` both characters. `Uint8Array.fromHex` marks a byte when one of its characters is marked. White space in base64 stands for nothing. Each call adds its step.

`fromBase64` has the gap of `atob`. Known gaps. `atob` leaves out a byte of which only the first two bits come from a tainted sign, because in a text of `btoa` these belong to the byte behind the input. `setFromHex` and `setFromBase64` write the bytes in front of a wrong character before they throw, and these bytes have no taint.

## URLs

`new URL(input, base)`, `URL.parse` and the `href` and `toString()` of the result keep the taint of the characters they take from `input`, for every scheme. Of `base` they keep the inputs, so the taint of an attacker source or of a message's origin, but not that of the page's own origin or of an element. The same holds for a relative URL on the address of the document, which holds the taint of `history.replaceState`, `pushState` and `location.hash`. Trimmed and removed whitespace drops its own taint only, and an escaped character carries the taint of the character it encodes.

1. `http`, `https` and other hierarchical URLs rebuild their spec from components, so separators they add, such as `://`, carry no taint. A host that is only lowercased keeps the taint of its characters. Labels that are written in another way, by IDNA or as an IP address, carry every input of the labels that they replace, with one flow for each input. So does a parameter of `URLSearchParams` that is no valid UTF-8.
2. `javascript:`, `data:`, `about:` and `blob:` URLs keep the taint of every character, in `pathname`, `search` and `hash` too. A scheme written in another case, such as `JavaScript:`, is lowercased and its characters lose taint.
3. `mailto:` and unknown schemes keep the taint of `href` only when the serialized URL equals the input after the whitespace removal above, and never in `pathname`, `search` or `hash`.
4. The setters of a URL and of a link, `location.hash`, and the changes of a URL through its `searchParams`, keep the taint of their value and of the rest of the URL, which moves with its characters. Of `mailto:` and unknown schemes they drop it. The other setters of `location` load a page, which knows no taint of the page before.

Taint offsets in a UTF-8 Gecko string count UTF-16 characters, as in the JavaScript string it came from (`taint/TaintUTF8.h`). A port keeps the taint of its digits. The address of a document keeps the taint of the text that `history.replaceState`, `pushState` or `location.hash` made it of, wherever a page reads it: `location`, `document.URL`, `document.baseURI`, the `url` of a history entry and the `destination.url` of a navigate event. When the text is equal to the address, only its inputs are taken over, which no event tells, and a page that writes its own address back changes nothing. When only the fragment differs, as after a click on a link to `#tab`, the text before it keeps the taint that it had, unless another input came along. An input in the origin of that text is dropped, since a page can only write the origin that it has. An element or a request that gives back the whole address of its page has the taint of `location.href`: `href`, `src`, `action` and `Request.url` of a fragment or an empty reference, and a form without an action. One in a window of `about:blank`, or in a frame of it whose page has changed its address since, has none.

A text that a page loads from a URL of its own keeps its taint: a `blob:` URL that the process of the page made, as a script, a module, a document, a `fetch()` or an `XMLHttpRequest`, and a `data:` URL as a script, a document or an `XMLHttpRequest`. Both also as the code of a worker, by `importScripts` and by `import`. A script keeps only what an attacker can fill, so code that the page fetched and loads from such a URL has no taint on its literals. A worklet takes over that of a `blob:` URL, but not that of a `data:` URL. Of a `data:` URL, `fetch()`, an `XMLHttpRequest` with `blob` and the document after a reload do not take it over. A style sheet has no taint, wherever its text is from. A document keeps the taint of its text, and that of a `srcdoc` the taint of the attribute, with every source, as `innerHTML` does with the same text. A link or a form that opens a `data:` URL passes on only what an attacker can fill.

Known gaps. On a page in a legacy encoding, the taint of a query that holds non-ASCII text can be on characters beside its own. In a stream with bytes that are no valid UTF-8, the first characters of a piece that begins inside of a broken character can have the taint of a neighbor.

## Languages

`Intl.ListFormat` keeps the taint of its texts, in `format` and `formatToParts`.

Known gap. The tags and codes of a language, a region, a currency or a time zone lose their taint, in `Intl.Locale`, `Intl.getCanonicalLocales`, `Intl.DisplayNames` and every `resolvedOptions()`. They let only letters, digits, `-`, `_`, `/` and `+` pass.
