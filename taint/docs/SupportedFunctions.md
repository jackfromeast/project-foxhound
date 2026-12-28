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
```

and [String functions](https://developer.mozilla.org/en/docs/Web/JavaScript/Reference/Global_Objects/String)

## Base64

`btoa` marks each sign that holds a bit of a tainted byte. Known gap: `atob` leaves out a byte of which only the first two bits come from a tainted sign, because in a text of `btoa` these belong to the byte behind the input.

## URLs

`new URL(input, base)`, `URL.parse` and the `href` and `toString()` of the result keep the taint of the characters they take from `input`, for every scheme. Of `base` they keep the inputs, so the taint of an attacker source or of a message's origin, but not that of the page's own origin or of an element. The same holds for a relative URL on the address of the document, which holds the taint of `history.replaceState`, `pushState` and `location.hash`. Trimmed and removed whitespace drops its own taint only, and an escaped character carries the taint of the character it encodes.

1. `http`, `https` and other hierarchical URLs rebuild their spec from components, so separators they add, such as `://`, carry no taint. A host that is only lowercased keeps the taint of its characters. Labels that are written in another way, by IDNA or as an IP address, carry every input of the labels that they replace, with one flow for each input. So does a parameter of `URLSearchParams` that is no valid UTF-8.
2. `javascript:`, `data:`, `about:` and `blob:` URLs keep the taint of every character, in `pathname`, `search` and `hash` too. A scheme written in another case, such as `JavaScript:`, is lowercased and its characters lose taint.
3. `mailto:` and unknown schemes keep the taint of `href` only when the serialized URL equals the input after the whitespace removal above, and never in `pathname`, `search` or `hash`.
4. The setters of a URL and of a link, `location.hash`, and the changes of a URL through its `searchParams`, keep the taint of their value and of the rest of the URL, which moves with its characters. Of `mailto:` and unknown schemes they drop it. The other setters of `location` load a page, which knows no taint of the page before.

Taint offsets in a UTF-8 Gecko string count UTF-16 characters, as in the JavaScript string it came from (`taint/TaintUTF8.h`). A port keeps the taint of its digits. The address of a document keeps the taint of the text that `history.replaceState`, `pushState` or `location.hash` made it of, wherever a page reads it: `location`, `document.URL`, `document.baseURI`, the `url` of a history entry and the `destination.url` of a navigate event. An input in the origin of that text is dropped, since a page can only write the origin that it has.

Known gaps. On a page in a legacy encoding, the taint of a query that holds non-ASCII text can be on characters beside its own.

## Languages

`Intl.ListFormat` keeps the taint of its texts, in `format` and `formatToParts`.

Known gap. The tags and codes of a language, a region, a currency or a time zone lose their taint, in `Intl.Locale`, `Intl.getCanonicalLocales`, `Intl.DisplayNames` and every `resolvedOptions()`. They let only letters, digits, `-`, `_`, `/` and `+` pass.
