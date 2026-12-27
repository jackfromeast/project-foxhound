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

## URLs

`new URL(input, base)`, `URL.parse` and the `href` and `toString()` of the result keep the taint of the characters they take from `input`, for every scheme. Trimmed and removed whitespace drops its own taint only, and an escaped character carries the taint of the character it encodes.

1. `http`, `https` and other hierarchical URLs rebuild their spec from components, so separators they add, such as `://`, carry no taint. A host that is only lowercased keeps the taint of its characters. Labels that are written in another way, by IDNA or as an IP address, carry all taint of the labels that they replace.
2. `javascript:`, `data:`, `about:` and `blob:` URLs keep the taint of every character, in `pathname`, `search` and `hash` too. A scheme written in another case, such as `JavaScript:`, is lowercased and its characters lose taint.
3. `mailto:` and unknown schemes keep the taint of `href` only when the serialized URL equals the input after the whitespace removal above, and never in `pathname`, `search` or `hash`.
4. The setters of a URL, a link and `location`, and the changes of a URL through its `searchParams`, keep the taint of their value and of the rest of the URL, which moves with its characters. Of `mailto:` and unknown schemes they drop it.

Known gaps. `new URL("/path", base)` does not take over the taint of the host of `base`, a port has no taint, and neither has the `name` of a performance entry. Taint offsets in a UTF-8 Gecko string count UTF-16 code units, as in the JavaScript string it came from. Hierarchical URLs and `URLSearchParams` count in them, but the others count bytes. So in a `javascript:`, `data:`, `about:` or `blob:` URL each non-ASCII character before a tainted part moves that taint toward the start, and one inside a tainted part cuts characters off its end. The same happens in every URL when a tab or line break stands behind a non-ASCII character, and on a page in a legacy encoding to the taint of a query that holds non-ASCII text.
