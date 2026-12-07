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

1. `http`, `https` and other hierarchical URLs rebuild their spec from components, so separators they add, such as `://`, carry no taint.
2. `javascript:`, `data:`, `about:` and `blob:` URLs keep the taint of every character, in `pathname`, `search` and `hash` too. A scheme written in another case, such as `JavaScript:`, is lowercased and its characters lose taint.
3. `mailto:` and unknown schemes keep the taint of `href` only when the serialized URL equals the input after the whitespace removal above, and never in `pathname`, `search` or `hash`.
4. The `hash` and `search` setters of a `javascript:`, `data:`, `about:` or `blob:` URL keep the taint of their value and of the rest of the URL. The setters of other URLs drop the taint of their value.

Known gaps. Taint offsets in a UTF-8 Gecko string count UTF-16 code units, as in the JavaScript string it came from. So each non-ASCII character before a tainted part of a URL moves that taint one or two bytes toward the start of the UTF-8 input, which after escaping can put it on up to six characters of escapes and separators before the tainted part, and a non-ASCII character inside a tainted part cuts as many characters off its end. On a page in a legacy encoding, the taint of a query that holds non-ASCII text can be misplaced the same way.
