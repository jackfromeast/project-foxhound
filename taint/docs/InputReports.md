# Input reports

An input report records a read of an attacker-controllable input by page script: the input, the key the page asked for, whether it was present, and the page frame that read it. Taint reports (`__taintreport`) show where tainted data ends up. Input reports show which inputs a page reads, including the names it asks for and does not find.

## Prefs

| Pref | Default | Effect |
|---|---|---|
| `tainting.input_report.enabled` | `false` | Turns input reports on. Off, each report point costs one load and one branch |
| `tainting.input_objects.enabled` | `true` | Marks attacker-derived plain objects, `Map`, and `Set` instances and reports their lookups when input reports are on |
| `tainting.input_comparisons.enabled` | `true` | Reports comparisons and searches on attacker-tainted strings as `compare` records when input reports are on |
| `tainting.input_reflection.enabled` | `true` | Records request parameters that a response writes back, as `reflection` records, when input reports are on |
| `tainting.input_reflection.min_length` | `8` | The shortest parameter value, in UTF-8 bytes, that reflection records look for, clamped to 4 to 256 |
| `tainting.input_reflection.cross_origin_redirects` | `false` | Keeps the `Location` reflection of a redirect to another origin, with its `input_url` cut to origin and path |
| `tainting.input_reflection.taint_stored` | `false` | Also taints stored reflections, whose value came in an earlier request |
| `tainting.input_report.tier_in_key` | `false` | For tests only. Adds the tier of the reading frame to the dedup key |

Input reports need `tainting.active`. Object marking and property records need all three of `tainting.active`, `tainting.input_report.enabled` and `tainting.input_objects.enabled`, and compare records `tainting.input_comparisons.enabled` in place of the last. Changes to these prefs take effect at runtime. Enabling object marking or compare records flushes JIT code and caches on the main thread and in dedicated workers so warmed paths use the recording hooks. Disabling them stops subsequent object marking, property records and compare records.

## The event

Records are kept per global and delivered once per microtask as a trusted `CustomEvent` named `__inputreport`, dispatched from C++ on the reading document's window. An `about:`, `data:` or `javascript:` document (`srcdoc` is `about:srcdoc`) whose parent's principal covers its own also gets a copy dispatched on the parent window, with `subframe` true. A consumer that runs in every frame dedupes the copies on `doc` and `seq`.

Records still pending when a document is hidden, as when its frame is removed, are delivered before its `pagehide` event, and the records of `pagehide` and `unload` handlers after the `unload` event. A flush never runs listeners inside a navigation: a `location` setter returns before any listener runs, and the records arrive at the next microtask checkpoint.

`detail`, its records and every object in them have a null prototype, so values or setters a page puts on `Object.prototype` never show through as fields. `detail` holds:

| Field | Meaning |
|---|---|
| `records` | the new records, in `seq` order |
| `counts` | `[seq, n]` for records whose repeat count grew since the last event |
| `dropped` | cumulative counts per reason: `excerpt`, `repeat`, `object_repeat`, `keyless_site`, `kind_budget`, `distinct_key`, `bytes`, `dedup_table`, `zone_mark_cap`, `compare_site_cap`, `oom` (a record that could not be stored, or a batch whose event could not be built), `no_window` (records of a document that is gone when they are flushed) |
| `doc` | a random id of the reading document, as a decimal string |
| `frame_url` | the reading document's URL |
| `page_url` | the top document's URL when its principal covers the reader's, else null |
| `workers` | the `worker_url` of each dedicated worker with records in this batch. A record's `worker` indexes this batch's list |
| `subframe` | true on the copy dispatched on the parent |

A record holds `kind` (`read`, `enumerate`, `property`, `compare` or `reflection`), `source`, `operation`, `key` (null for a whole-value read), `names` (an enumeration's listed names), `present`, `count` (the number of values of a read that returns several, such as `getAll`, where `present` means at least one), `value_match` (for `URLSearchParams.has(name, value)`), `taint_sources` (the attacker sources of the value or object), `excerpt` (an untainted copy of at most 128 characters of a string value), `site` (`filename`, `line`, `pos`, `function`, `scripthash`, `scriptline`), `tier`, `input_url` (when the input belongs to another document), `worker` (an index into this batch's `workers`) and `seq`. A `property` record also holds `mark` (a numeric marked-object identifier) and `via` (how the object received its mark). For a `property` record, `excerpt` is null whenever `taint_sources` includes `document.cookie` or `cookieStore.get`, even if the object has other attacker sources. A `compare` record is described in [Comparisons](#comparisons), and a `reflection` record in [Reflections](#reflections).

`site.pos` is the column the script's line table gives for the reading instruction, the same in every tier. A method call has the column of the method's name. A getter read in an expression, after a call or an operator or as an argument, has the column of the start of its member expression. On the right of an assignment it has no column entry of its own and takes the last one before it: the call in the target, as in `document.getElementById('o').textContent = location.hash`, where the read of `location.hash` has the column of `getElementById`, or without a call the start of the statement, as in `o.innerHTML = location.search`.

## Sources

WebIDL reads are reported by the C++ method the binding calls. Plain-object property lookups and `Map` and `Set` lookups are reported by the JS engine. Every JIT tier reports both.

| Source | Operations | `present` |
|---|---|---|
| `URLSearchParams` (also through `URL.searchParams`) | `get`, `getAll`, `has`, `delete`, `set` with the key, `size`, `toString`, and `iterate` (an enumeration of the keys, for every iteration and `forEach`) | the key exists. `getAll`: at least one value. `size`, `toString`, `iterate`: at least one entry |
| `location.href`, `location.origin`, `location.protocol`, `location.host`, `location.hostname`, `location.port`, `location.pathname`, `location.search`, `location.hash` | `get` with no key. `toString()` and `String(location)` report as `location.href` | the value is not empty |
| `document.URL`, `document.documentURI`, `document.baseURI` (also `node.baseURI`), `document.referrer`, `document.cookie` | `get` with no key. `document.URL` has its own entry, though its value's taint source is `document.documentURI`. A `data:` document's empty cookie string is reported, a sandboxed document's `document.cookie` throws and is not | the value is not empty |
| `window.name` | `get` with no key. A read of another window's name goes to the reader, with `input_url` | the name is not empty |
| `URL`, and `Link` for `<a>` and `<area>` | the member as the operation (`href`, `origin`, `protocol`, `username`, `password`, `host`, `hostname`, `port`, `pathname`, `search`, `hash`), no key. `toString()` and `toJSON()` report as `href`. An input only when the value, or else the whole URL, carries an attacker source | the value is not empty |
| `MessageEvent` | `data`, `origin` and `lastEventId`, no key. A string gets an excerpt, other data a type tag such as `[object]`. Each record also holds `channel` (the interface of the object the message arrived on, such as `Window`, `MessagePort`, `BroadcastChannel`, `Worker`, `WebSocket`, `EventSource` or `DedicatedWorkerGlobalScope`, or `unknown` before dispatch), `origin` (the event's origin) and `trusted` | `data`: not null or undefined. `origin`, `lastEventId`: not empty |
| `history.state` | `state`, no key. A string state gets an excerpt and its attacker sources, other states a type tag. popstate's `e.state`, the same object, is not reported | the state is not null |
| `NavigationHistoryEntry` | `getState`, no key, as for `history.state` | the state is not undefined |
| `IndexedDB` | a read of `request.result` with the request's method as the operation (`get`, `getKey`, `getAll`, `getAllKeys`, `getAllRecords`, `count`), on object stores and indexes, with the key when the request asked for one key. `cursor.key` and `cursor.value` carry the cursor's key. Strings and numbers become keys in decimal, array and binary keys give none | `get`, `getKey`, `cursor.*`: not undefined. `getAll*`: at least one value, with `count`. `count`: greater than 0 |
| `NavigationHistoryEntry.url`, `NavigationDestination.url` | `get`, no key, for `navigation.currentEntry.url` (any history entry's `url`) and a navigate event's `destination.url`. Both are also taint sources | the URL is not empty |
| `WorkerLocation.href`, `.origin`, `.protocol`, `.host`, `.hostname`, `.port`, `.pathname`, `.search`, `.hash` | `get`, no key, for `self.location` in a worker. `String(self.location)` reports as `WorkerLocation.href`. All are also taint sources | the value is not empty |
| `StorageEvent` | `key`, `newValue`, `oldValue` and `url`, no key. All four are also the taint source `StorageEvent`, marked when read | the field is not null or empty |
| `cookieStore` | `get` and `getAll` with the name as the key, at the calling script's site, recorded when the promise resolves. The values are also the taint source `cookieStore.get` | a cookie was found. `getAll` adds `count` |
| `localStorage`, `sessionStorage` | `getItem`, `named` (a property get, `in`, a property descriptor, `Object.entries`, `Object.values`, spread and `JSON.stringify`) with the key, `key` (the returned name is the key), `length`, and `keys` (an enumeration of the names, for `Object.keys` and `for...in`) | the key exists. `key`: a name was returned. `length`, `keys`: at least one item |
| `object` | `GetProp`, `GetElem`, `In`, `HasOwn` on a marked plain object, with the queried property name as `key` | the property exists. `HasOwn` requires an own property |
| `Map` | `MapGet` (from `get`, `getOrInsert`, and `getOrInsertComputed` on hit) and `MapHas` (from `has` and `getOrInsertComputed`) on a marked `Map`, with string or 32-bit integer keys formatted in decimal | the key exists before any insertion |
| `Set` | `SetHas` on a marked `Set`, with string or 32-bit integer keys formatted in decimal | the key exists |

A `URLSearchParams` is an input only when its keys or values, or the URL that owns it, carry an attacker source.

A plain object is marked when an attacker-tainted string supplies a property key or value, or when `JSON.parse` reads attacker-tainted JSON. `Object.assign` and object spread or rest share the source's mark ID with a newly marked destination and set `via` to `assign` or `spread`. `Object.defineProperties` does the same with `via: "key"`. Copying into a previously marked destination preserves its mark ID and `via`. Copying an object onto itself does not replace its own mark ID or `via`. A `Map` is marked when an attacker-tainted string is inserted as a key or value through `set`, `getOrInsert`, `getOrInsertComputed`, `new Map(iterable)`, `Map.groupBy`, `JS::MapSet`, or `JS::MapGetOrInsert`, or when constructed from a marked `Map`. A `Set` is marked when an attacker-tainted string is inserted through `add`, `new Set(iterable)`, or `JS::SetAdd`, or when derived from a marked `Set` through `new Set(set)`, `union`, `intersection`, `difference`, or `symmetricDifference` (with `union`, `intersection`, and `symmetricDifference` also propagating marks from a marked `Set` or `Map` argument). Tainted expando property writes and `Object.assign` from a marked object can also mark a `Map` or `Set`, though expando property reads on `Map` and `Set` are not reported. Internal lookups inside `Map.groupBy` and `Set.prototype` set methods are suppressed so they do not emit spurious `MapGet`, `MapHas`, or `SetHas` records. Non-string, non-int32 keys on `Map` and `Set` are skipped. Structured cloning writes `SCTAG_INPUT_OBJECT_MARK` (`0xFFFF7F01`) outside IndexedDB scope (`DifferentProcessForIndexedDB`) to preserve marks on empty and non-string plain objects, `Map`, and `Set` instances across `structuredClone`, `postMessage`, `history.replaceState`, and `navigation.updateCurrentEntry`. IndexedDB buffers omit `SCTAG_INPUT_OBJECT_MARK` and mark deserialized string-bearing plain objects, `Map`, and `Set` instances on read (cloning marked `Map` and `Set` string keys with standard string taint on write). `MessageEvent.data` marks plain-object, `Map`, and `Set` containers. `Object.fromEntries`, `Object.groupBy`, and `Object.defineProperty` also recognize tainted keys. Reads through a marked prototype are reported, and `Object.create` with a marked prototype shares the prototype's mark ID with `via: "proto"`. Enumerating a marked object via `Object.keys`, `Object.entries`, `Object.getOwnPropertyNames`, `Reflect.ownKeys`, `for...in`, or `Map` and `Set` iterators returns fresh non-atom tainted key copies (leaving empty keys, symbols, and `Map.prototype.values()` untouched) without tainting interned atoms or sharing cached iterators across distinct objects. Arrays, DOM objects, proxies, weak collections, and iterators are not marked as input objects.

A hashchange event's `newURL` and `oldURL` are the taint source `HashChangeEvent`, marked when the event is created, but their reads are not reported, because the event's getters are generated.

The `tainting.source.*` prefs gate the taint of a source, not its reports: with `tainting.source.location.search` off, reads of `location.search` are still reported, with empty `taint_sources`, but a `URLSearchParams` built from it carries no attacker source, so its misses are not reported.

## Comparisons

A `compare` record is made when page script compares or searches two strings of which exactly one carries an attacker source, and that source is not `document.cookie`, `cookieStore.get`, `localStorage.getItem`, `sessionStorage.getItem` or `StorageEvent`. The other string is the needle and becomes the `key`, or for a search or a RegExp the receiver or input is the tainted string and the search string or the RegExp's `source` is the `key`, and a needle that itself carries an attacker source makes no record. Empty needles and a string compared with itself make no record. `present` is whether the two strings were equal, also for `!==` and `!=`, whether a search found its needle, or whether a RegExp matched, and `excerpt` is an untainted copy of the tainted string for equal and unequal strings alike, null when it carries cookie taint. Every tier makes the same records, and in Ion a record has the comparison's own position.

| `source` | `operation` | Made by |
|---|---|---|
| `string` | `StrictEq`, `StrictNe`, `Eq`, `Ne` | `===`, `!==`, `==`, `!=` with two strings, in either order, a string `case` label (as `StrictEq`), and `==` with an object after `ToPrimitive` |
| `string` | `Object.is` | `Object.is` with two strings |
| `string` | `includes`, `indexOf`, `lastIndexOf`, `startsWith`, `endsWith` | the `String.prototype` methods on a primitive string with a string argument and any position argument. A `String` object receiver or a needle of another type makes no record |
| `string` | `search`, `match`, `replace`, `replaceAll`, `split` | the methods with a string used as a string: a flat `search` or `match`, `replace` and `replaceAll` with a string pattern (a callable replacer included) and `split` with a string separator. `present` of `split` is whether the separator occurs |
| `RegExp` | `test`, `exec`, `search`, `match`, `matchAll`, `replace`, `replaceAll`, `split` | a RegExp run, named after the outermost `RegExp.prototype` or `String.prototype` method the page called. `flags` holds the RegExp's flags in the order of `RegExp.prototype.flags`. A failed run with `lastIndex` past 0 that ends a loop the engine runs itself (global `match`, `replace` and `replaceAll`, `matchAll`, `split`) makes no record, and a run with `lastIndex` past the end of the input makes none. The slow path of `split`, taken for a limit that is not a number, a RegExp subclass or a RegExp with own properties, runs a sticky copy of the RegExp at every position, so its records carry the `y` flag and it records the miss at position 0 also when the separator occurs later |
| `Array` | `includes`, `indexOf`, `lastIndexOf` | each string element the search compares with a string search element, in the search's order and up to the element it stops at. When the engine reads the elements as dense storage, which includes plain array-likes and `arguments`, a search whose needle is the search element records one miss, and one whose input is the search element records at most 256 elements. Proxies and objects with sparse or accessor elements record every pair |

Comparisons inside self-hosted code make no record, except where a page method uses them as listed above. So a `String.prototype` search passed to an Array method, as in `names.map(String.prototype.indexOf, input)`, makes no record, while a RegExp method passed the same way records under its own name. The reverse direction of a search, as in `'a,b'.includes(tainted)`, makes no record. A site, the reading frame's script position whatever the tier, keeps its first 32 distinct needles; later ones count as `compare_site_cap`.

## Reflections

A `reflection` record says that a response wrote a request parameter back. It holds `source` `server.reflection`, `key` (the parameter name), `canary` (what was found), `where`, the same string as `operation`, `present` true, `taint_sources` (`server.reflection` when the reflected characters were tainted, below, else empty), `excerpt`, `site` and `tier` null, `input_url` (the request that sent the parameter) and `seq`. `where` is one of:

| `where` | Found in |
|---|---|
| `Location` | the `Location` header of a redirect response |
| `Refresh` | the `Refresh` header, or the `content` of `<meta http-equiv="refresh">` |
| `Set-Cookie` | a `Set-Cookie` header |
| `text` | network-parsed HTML text outside `<script>` and `<style>`, including `<title>`, `<textarea>` and a `text/plain` document |
| `attribute` | any other attribute value of network-parsed HTML, SVG or MathML |
| `inline script` | the text of a network-parsed HTML or SVG `<script>` of any type |
| `response body` | the text of an external script, or the text or JSON body of a `fetch()` or `XMLHttpRequest` when page script reads it |

Candidates. Only query parameters of `http` and `https` requests for documents, frames, scripts, `fetch`, `XMLHttpRequest` and beacons count. A value qualifies when it is 8 to 512 UTF-8 bytes long, has at least 5 distinct bytes, and has at least two of lowercase letters, uppercase letters, digits and other bytes, or at least 16 bytes with 6 distinct ones, and is not the request's own origin. Words, numbers and short values never qualify. A value with punctuation also gives its longest run of letters, digits, `-` and `_` when that run is at least 16 bytes long with 6 distinct bytes and holds a digit and a letter, or is at least 24 bytes long with 8 distinct bytes and no `-` or `_`. When only that run comes back, `canary` is the run. Values are matched as the parsers deliver them: HTML character references are decoded, while percent escapes, JS escapes and base64 are not.

Stored reflections. The parent process keeps the candidates of earlier requests for two hours, per origin attributes (so per container, private browsing and partition) and site (the eTLD+1, or host and port for IP addresses and hosts without a public suffix). A document, and a script, `fetch` or `XMLHttpRequest` whose requester has the same site, is also scanned for those, and their record's `input_url` is the earlier request. A container's candidates go when its data is cleared, as when Playwright closes a context, and all go when a pref turns reflections off.

Delivery. A document's records wait until its document element was inserted and `DOMDocElementInserted` was dispatched, so that listeners installed then receive them. Header reflections of earlier redirect hops reach the landing document. A redirect to another origin drops `Set-Cookie` and `Refresh` reflections, and drops `Location` ones unless `tainting.input_reflection.cross_origin_redirects` is on. A `fetch()` reports nothing for opaque, opaque-redirect and error responses, and no `Set-Cookie` for CORS responses. A failed `XMLHttpRequest` reports nothing. Header reflections of a script, and `Set-Cookie` of an `XMLHttpRequest`, are reported only when the response has the document's origin. A script that redirected to a URL of another origin than the document is not scanned, because the page does not see that URL. Only the first 256 parameters of a URL are looked at. `input_url` keeps its query only when it has the receiving document's origin.

Taint. The reflected characters of HTML text, attribute values, inline and external scripts and `fetch()` and `XMLHttpRequest` text and JSON carry the attacker source `server.reflection` (pref `tainting.source.server.reflection`), with one operation per key that carried the value, whose arguments are the key, `where` and `input_url`. They carry it when the value came in a link an attacker can hand over: the document's own query, or for a script, `fetch` or `XMLHttpRequest` a value that a navigation URL with the same origin attributes (container, private browsing and partition) also carried in its query or fragment. Stored reflections are tainted only with `tainting.input_reflection.taint_stored`. So `JSON.parse` of a reflected island or response, and an object literal of a reflected script, give marked objects, and comparing a reflected string makes `compare` records, except with another attacker-tainted string (see [Comparisons](#comparisons)).

Parsing reports no sink for an element with a reflected attribute or for reflected script text, which also hides any other taint they carry, and removing and inserting the same node again reports none either. A clone of such a node reports when it is inserted, including the contents of a `<template>`, and so does an element after page script set one of its run-or-load attributes. Script that passes a reflected value to a sink is reported. String literals in lazily compiled functions, a string literal with the characters of an identifier of the same script, which shares its parser atom, and object-literal keys keep no taint.

While reflections are on, scripts are fetched as source, so the disk cache never hands back a compiled script in place of its text, and a script whose text carries taint is never cached for another document.

Not scanned: workers and their `fetch`, `XMLHttpRequest` and `importScripts()`, responses a service worker answers, `keepalive` fetches, request bodies, paths, fragments and headers, HTML comments and `<style>`, `document.write()` and `innerHTML`, standalone XML, SVG and XHTML documents, `view-source:`, `XMLHttpRequest` `document`, `blob` and `arraybuffer` responses, `fetch()` bodies read as streams, blobs or buffers, `204` responses and network error pages, and the headers of cached responses.

## What is not recorded

A read is not recorded when there is no script frame, when the reading frame's realm has the system or an expanded principal or is a sandbox, when its script was introduced by the debugger (Playwright's init scripts and `page.evaluate`, DevTools input) or by an `eval` or `Function` in such code, when it runs in a worker debugger's global (Playwright's worker code), while a taint or input report is being dispatched, or when a derived object such as `URLSearchParams` carries no attacker source.

## Budgets

Records are deduplicated on kind, source, operation, key and call site, with a repeat count. The first record of each distinct (kind, source, key) is kept until a document holds 4096 of them per kind. `property` and `compare` records also distinguish present from absent, including in this distinct-key budget, and `compare` records their RegExp flags. A known key at another site or operation has a budget of 4096 records, and `compare` records have 4096 of their own. A `mark` ID gets up to 256 non-distinct property records, shared across copies that inherit that ID, before excess records count as `object_repeat`; this limit does not apply with the test-only `tier_in_key` pref. A zone holds at most 4096 marked objects; excess marking attempts count as `zone_mark_cap`. A keyless source keeps the first record of up to 256 sites. Enumerations have 1024 records. A document holds at most 4 MiB. Under pressure excerpts go first, then repeats, then keyless sites, and a distinct key last.

## Taint reports while input reports are on

`__taintreport` then carries `doc` and `seq` from the same counter, and goes to the own window and the parent by the rule above. With input reports off it keeps its old targets. In either case a report that cannot be delivered never throws into the page. In either case the report and its parent copy are objects with a null prototype whose fields are defined, not assigned, so setters or values a page puts on `Object.prototype` can neither change nor drop a field. While `tainting.active` is set, `document.open()` keeps the window's listeners of `__taintreport` and `__inputreport`.

## Workers

A dedicated worker, nested or not, sends its records to its owner window on the main thread from its microtask checkpoint, which delivers them with the window's next event. The relay goes by the owner window's id, so it also arrives after the owner terminates the worker. Shared and service workers have no owner window: their records are dropped, and the first drop of each worker logs one console warning with its count.
