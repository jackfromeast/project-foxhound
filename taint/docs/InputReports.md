# Input reports

An input report records a read of an attacker-controllable input by page script: the input, the key the page asked for, whether it was present, and the page frame that read it. Taint reports (`__taintreport`) show where tainted data ends up. Input reports show which inputs a page reads, including the names it asks for and does not find.

## Prefs

| Pref | Default | Effect |
|---|---|---|
| `tainting.input_report.enabled` | `false` | Turns input reports on. Off, each report point costs one load and one branch |
| `tainting.input_objects.enabled` | `true` | Marks attacker-derived plain objects, `Map`, and `Set` instances and reports their lookups when input reports are on |
| `tainting.input_comparisons.enabled` | `true` | Reports comparisons and searches on attacker-tainted strings and message origins as `compare` records when input reports are on |
| `tainting.input_lookups.enabled` | `true` | Reports lookups of attacker-tainted strings in the objects, `Map`s and `Set`s of a page as `lookup` records, with the names that these have, when input reports are on |
| `tainting.input_reflection.enabled` | `true` | Records request parameters that a response writes back, as `reflection` records, when input reports are on |
| `tainting.input_reflection.min_length` | `8` | The shortest parameter value, in UTF-8 bytes, that reflection records look for, clamped to 4 to 256 |
| `tainting.input_reflection.cross_origin_redirects` | `false` | Keeps the `Location` reflection of a redirect to another origin, with its `input_url` cut to origin and path |
| `tainting.input_reflection.taint_stored` | `false` | Also taints stored reflections, whose value came in an earlier request |
| `tainting.input_reflection.path` | `true` | Also looks for the path segments of a document or frame request, with the key `path:<index>` |
| `tainting.input_reflection.path_taint` | `true` | Taints reflected path segments under the rules of query values, except URL echoes |
| `tainting.input_comparisons.cookies` | `true` | Also makes compare and lookup records whose input carries only cookie taint, possibly with storage taint, except RegExp runs ([Comparisons](#comparisons)) |
| `tainting.input_report.tier_in_key` | `false` | For tests only. Adds the tier of the reading frame to the dedup key |

Input reports need `tainting.active`. Object marking and property records need all three of `tainting.active`, `tainting.input_report.enabled` and `tainting.input_objects.enabled`, and compare records `tainting.input_comparisons.enabled` in place of the last, and lookup records `tainting.input_lookups.enabled`. Changes to these prefs take effect at runtime. Enabling object marking, compare records or lookup records flushes JIT code and caches on the main thread and in dedicated workers so warmed paths use the recording hooks. Disabling them stops subsequent object marking, property records, compare records and lookup records.

## The event

Records are kept per global and delivered once per microtask as a trusted `CustomEvent` named `__inputreport`, dispatched from C++ on the reading document's window. An `about:`, `data:` or `javascript:` document (`srcdoc` is `about:srcdoc`) whose parent's principal covers its own also gets a copy dispatched on the parent window, with `subframe` true. A consumer that runs in every frame dedupes the copies on `doc` and `seq`.

Records still pending when a document is hidden, as when its frame is removed, are delivered before its `pagehide` event, and the records of `pagehide` and `unload` handlers after the `unload` event. A flush never runs listeners inside a navigation: a `location` setter returns before any listener runs, and the records arrive at the next microtask checkpoint.

`detail`, its records and every object in them have a null prototype, so values or setters a page puts on `Object.prototype` never show through as fields. `detail` holds:

| Field | Meaning |
|---|---|
| `records` | the new records, in `seq` order, except those of the next two lists |
| `throws` | the new records of kind `throw`, in `seq` order ([Errors](#errors)) |
| `compared_inputs` | the new `compare` records of two inputs, in `seq` order ([Two inputs](#two-inputs)) |
| `counts` | `[seq, n]` for records whose repeat count grew since the last event. A record counts the reads of its own value ([Values](#values)) |
| `other_values` | `[seq, n]` for places with reads of values that have no record, when `n` grew. `seq` is the first record of the place. A build without this list has one record for all values of a place |
| `other_keys` | `[seq, n]` for places that compared an input with needles that have no record, when the number `n` of these comparisons grew. `seq` is the first record of the input at the place ([Comparisons](#comparisons)) |
| `dropped` | cumulative counts per reason: `excerpt`, `repeat`, `object_repeat`, `keyless_site`, `kind_budget`, `distinct_key`, `bytes`, `dedup_table`, `zone_mark_cap`, `compare_site_cap`, `lookup_site_cap`, `lookup_budget`, `oom` (a record that could not be stored, or a batch whose event could not be built), `no_window` (records of a document that is gone when they are flushed) |
| `doc` | a random id of the reading document, as a decimal string |
| `frame_url` | the reading document's URL |
| `page_url` | the top document's URL when its principal covers the reader's, else null |
| `workers` | the `worker_url` of each dedicated worker with records in this batch. A record's `worker` indexes this batch's list |
| `subframe` | true on the copy dispatched on the parent |

A record holds `kind` (`read`, `enumerate`, `property`, `compare`, `lookup`, `reflection` or `throw`), `source`, `operation`, `key` (null for a whole-value read), `names` (the names that an enumeration lists or that the table of a lookup has), `names_cut` (true when one of them was cut, and for an enumeration also when names were left out), `present`, `count` (the number of values of a read that returns several, such as `getAll`, where `present` means at least one), `value_match` (for `URLSearchParams.has(name, value)`), `taint_sources` (the attacker sources of the value or object, and for a compare or lookup record of a message origin the compare-only source `MessageEvent.origin`), `excerpt` (an untainted copy of at most 128 characters of a string value), `site` (`filename`, `line`, `pos`, `function`, `scripthash`, `scriptline`), `tier`, `input_url` (when the input belongs to another document), `worker` (an index into this batch's `workers`) and `seq`. A `property` record also holds `mark` (a numeric marked-object identifier), `via` (how the object received its mark) and `input_names` (true when an attacker can have chosen a key of the object, by the rule in [Sources](#sources), and false when the object only holds an input as a value, so that its names are words of the page). For a `property` record, `excerpt` is null whenever `taint_sources` includes `document.cookie` or `cookieStore.get`, even if the object has other attacker sources. A `compare` record is described in [Comparisons](#comparisons), a `lookup` record in [Lookups](#lookups), a `reflection` record in [Reflections](#reflections), and a `throw` record in [Errors](#errors).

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

A `URLSearchParams` is an input only when its keys or values, or the URL that owns it, carry an attacker source. One made of an empty text has no characters that could. Its `taint_sources` are all parts of the address that the window has read empty since it last made one of an empty text, because nothing tells which of them the text was: a router that keeps `location.search` and `location.hash` together gives both.

A plain object is marked when an attacker-tainted string supplies a property key or value, or when `JSON.parse` reads attacker-tainted JSON. `Object.assign` and object spread or rest share the source's mark ID with a newly marked destination and set `via` to `assign` or `spread`. `Object.defineProperties` does the same with `via: "key"`. Copying into a previously marked destination preserves its mark ID and `via`. Copying an object onto itself does not replace its own mark ID or `via`. A `Map` is marked when an attacker-tainted string is inserted as a key or value through `set`, `getOrInsert`, `getOrInsertComputed`, `new Map(iterable)`, `Map.groupBy`, `JS::MapSet`, or `JS::MapGetOrInsert`, or when constructed from a marked `Map`. A `Set` is marked when an attacker-tainted string is inserted through `add`, `new Set(iterable)`, or `JS::SetAdd`, or when derived from a marked `Set` through `new Set(set)`, `union`, `intersection`, `difference`, or `symmetricDifference` (with `union`, `intersection`, and `symmetricDifference` also propagating marks from a marked `Set` or `Map` argument). Tainted expando property writes and `Object.assign` from a marked object can also mark a `Map` or `Set`, though expando property reads on `Map` and `Set` are not reported. Internal lookups inside `Map.groupBy` and `Set.prototype` set methods are suppressed so they do not emit spurious `MapGet`, `MapHas`, or `SetHas` records. Non-string, non-int32 keys on `Map` and `Set` are skipped. Structured cloning writes `SCTAG_INPUT_OBJECT_MARK` (`0xFFFF7F01`) outside IndexedDB scope (`DifferentProcessForIndexedDB`) to preserve marks on empty and non-string plain objects, `Map`, and `Set` instances across `structuredClone`, `postMessage`, `history.replaceState`, and `navigation.updateCurrentEntry`. IndexedDB buffers omit `SCTAG_INPUT_OBJECT_MARK` and mark deserialized string-bearing plain objects, `Map`, and `Set` instances on read (cloning marked `Map` and `Set` string keys with standard string taint on write). `MessageEvent.data` marks plain-object, `Map`, and `Set` containers. `Object.fromEntries`, `Object.groupBy`, and `Object.defineProperty` also recognize tainted keys. Reads through a marked prototype are reported, and `Object.create` with a marked prototype shares the prototype's mark ID with `via: "proto"`. When an attacker can have chosen one of its keys, enumerating a marked object via `Object.keys`, `Object.entries`, `Object.getOwnPropertyNames`, `Reflect.ownKeys`, `for...in`, or `Map` and `Set` iterators returns fresh non-atom tainted key copies (leaving empty keys, symbols, and `Map.prototype.values()` untouched) without tainting interned atoms or sharing cached iterators across distinct objects. An attacker can have chosen a key of an object that got a tainted key, of a message, of a structured clone, of a JSON text in which a `{` or the name of a member up to its end is tainted, and of a copy of any of these. `JSON.stringify` gives the `{` of such an object its taint. The keys of an object that only holds a tainted value are words of the page and stay without taint. Arrays, DOM objects, proxies, weak collections, and iterators are not marked as input objects. An object whose only names are `value` and `done`, as an iterator gives it for each character of a tainted text, is not marked by its value.

A hashchange event's `newURL` and `oldURL` are the taint source `HashChangeEvent`, marked when the event is created, but their reads are not reported, because the event's getters are generated.

The `tainting.source.*` prefs gate the taint of a source, not its reports: with `tainting.source.location.search` off, reads of `location.search` are still reported, with empty `taint_sources`, but a `URLSearchParams` built from it carries no attacker source, so its misses are not reported.

## Comparisons

A `compare` record is made when page script compares or searches two strings, and one of them carries an attacker source that is not only `localStorage.getItem`, `sessionStorage.getItem` or `StorageEvent`, or the compare-only source `MessageEvent.origin`. An input whose sources are `document.cookie` or `cookieStore.get`, with or without storage ones, is a cookie input: it makes records only while `tainting.input_comparisons.cookies` is on, and never in a RegExp run, because a RegExp's `source` carries no taint and can be built from a cookie value. A cookie input's records have a null `excerpt` and are kept apart from other inputs' records in dedup and in the needle cap of their site. Their `key` is a string without attacker taint, which for an equal pair or a found search is, or is part of, the cookie value. The other string is the needle and becomes the `key`, or for a search or a RegExp the receiver or input is the tainted string and the search string or the RegExp's `source` is the `key`. A needle can be an input too ([Two inputs](#two-inputs)). A RegExp's `source` carries no taint, so a RegExp built from attacker or cookie text and run on an input that is not a cookie input still records that text as its `key`. Empty needles and a string compared with itself make no record. `present` is whether the two strings were equal, also for `!==` and `!=`, whether a search found its needle, or whether a RegExp matched, and `excerpt` is an untainted copy of the tainted string for equal and unequal strings alike, null when it carries cookie taint. Every tier makes the same records, and in Ion a record has the comparison's own position.

| `source` | `operation` | Made by |
|---|---|---|
| `string` | `StrictEq`, `StrictNe`, `Eq`, `Ne` | `===`, `!==`, `==`, `!=` with two strings, in either order, a string `case` label (as `StrictEq`), and `==` with an object after `ToPrimitive` |
| `string` | `Object.is` | `Object.is` with two strings |
| `string` | `includes`, `indexOf`, `lastIndexOf`, `startsWith`, `endsWith` | the `String.prototype` methods on a primitive string with a string argument and any position argument. A `String` object receiver or a needle of another type makes no record |
| `string` | `search`, `match`, `replace`, `replaceAll`, `split` | the methods with a string used as a string: a flat `search` or `match`, `replace` and `replaceAll` with a string pattern (a callable replacer included) and `split` with a string separator. `present` of `split` is whether the separator occurs |
| `RegExp` | `test`, `exec`, `search`, `match`, `matchAll`, `replace`, `replaceAll`, `split` | a RegExp run, named after the outermost `RegExp.prototype` or `String.prototype` method the page called. `flags` holds the RegExp's flags in the order of `RegExp.prototype.flags`. A failed run with `lastIndex` past 0 that ends a loop the engine runs itself (global `match`, `replace` and `replaceAll`, `matchAll`, `split`) makes no record, and a run with `lastIndex` past the end of the input makes none. The slow path of `split`, taken for a limit that is not a number, a RegExp subclass or a RegExp with own properties, runs a sticky copy of the RegExp at every position, so its records carry the `y` flag and it records the miss at position 0 also when the separator occurs later |
| `Array` | `includes`, `indexOf`, `lastIndexOf` | each string element the search compares with a string search element, in the search's order and up to the element it stops at. When the engine reads the elements as dense storage, which includes plain array-likes and `arguments`, a search whose needle is the search element records one miss, and one whose input is the search element records at most 256 elements and the one that it found. Proxies and objects with sparse or accessor elements record every pair |

`MessageEvent.origin` is a compare-only source, on with `tainting.source.MessageEvent.origin`. Each read of a message event's non-empty `origin`, on a window, a `BroadcastChannel`, an `EventSource` or a `WebSocket`, returns a new string that carries it with the origin as its argument, and strings derived from it, such as `toLowerCase()`, `slice` or `new URL(origin).hostname`, keep it. A `MessagePort` or dedicated worker message has an empty origin, which is not marked. So `e.origin === "https://trusted.example"`, `e.origin === location.origin`, `allowed.includes(e.origin)`, `e.origin.endsWith(".trusted.example")`, a RegExp `test` and `e.origin === "null"` make compare records whose `taint_sources` hold `MessageEvent.origin` and whose `excerpt` is the origin. Compared with a string that carries a recorded attacker source, the origin is the needle and the `key`: `e.origin !== params.get("parentOrigin")` and `e.data.origin === e.origin` record the attacker string as the input. Such a record has `other_sources` and is the one exception from the rule of [two inputs](#two-inputs). An origin that is looked up in a `Set`, a `Map` or an object makes a `lookup` record ([Lookups](#lookups)). It is no attacker source: Wave 3 marks no object with it, and sink reports leave its ranges out ([Sinks.md](Sinks.md#compare-only-taint)).

### Two inputs

A comparison in which both strings carry sources has a record without a `key`, because a key is a text of the page. These records come in `compared_inputs`, not in `records`, because a reader that does not know them would take the missing key for an empty constant. A place counts their repeats, values and needles as for all others. The fields of their own are:

| Field | Meaning |
|---|---|
| `other_excerpt` | an untainted copy of the string that the input was compared with, cut as `excerpt` is, or null when it carries `document.cookie` or `cookieStore.get` |
| `other_sources` | the attacker sources of that string, and the compare-only source `MessageEvent.origin` |

`excerpt` and `taint_sources` are of the string that comes first in this list, on whichever side it stands:

1. A message (`MessageEvent`, `WebSocket.MessageEvent.data`), because it can come at any time.
2. What the page was opened with: the address and its parts, `document.referrer`, `window.name` and all other attacker sources that this list does not name.
3. A value that a server wrote back (`server.reflection`).
4. The origin of a message (`MessageEvent.origin`).

Of two strings of the same rank it is the left operand, or the item that an `Array` is searched for. The text that a `String` method searches is always the input, whatever the needle is. Cookies and storage values are only ever the other string: two of them make no record, and neither does a search of an input in one of them. Each string that an input is compared with has a record of its own. These strings are told apart by a hash of their whole text and by their sources, those of a cookie by their sources alone.

One comparison of two inputs keeps its `key` and comes in `records`, because readers know it: that of an attacker string with the origin of a message. Its `key` is the origin, no text of the page, which `other_sources` with `MessageEvent.origin` tells. It has no `other_excerpt`.

So `e.data.id === params.get("id")` with the message `"7"` and the address `?id=x` has `excerpt` `7`, `taint_sources` `["MessageEvent"]`, `key` null, `other_excerpt` `x` and `other_sources` `["location.search"]`.

### Numbers

A tainted string compared with a number also makes a record, under the input rule above, cookie inputs included, whose `key` is the number as `String(number)` gives it (`0` for `-0`) and whose `needle_type` is `number`. `needle_type` is present only on such records, and a number needle and a string needle with the same text are distinct needles. These pairs count: `==` and `!=` (`present` is whether `==` holds after the string is converted), `===` and `!==`, `Object.is` (`present` false), a `switch` with integer `case` labels (`StrictEq`, one record per label: a dense `switch` compiles to a table and records its labels at the `switch`, at most 32 per run, and a sparse one records each label at its own position, as string labels do), and the number elements of an `Array` search whose search element is the tainted string. `NaN` makes no record, and neither do `<`, `<=`, `>` and `>=`, a comparison with a boolean, `null` or `undefined`, or a number derived from the string, as in `Number(s) === 5665`, since numbers carry no taint. A number derived from a cookie or storage value carries no taint either, so it can become a `key`, unlike a cookie string.

### Places

Comparisons inside self-hosted code make no record, except where a page method uses them as listed above. So a `String.prototype` search passed to an Array method, as in `names.map(String.prototype.indexOf, input)`, makes no record, while a RegExp method passed the same way records under its own name. The reverse direction of a search, as in `'a,b'.includes(tainted)`, makes no record.

A site, the reading frame's script position whatever the tier, keeps the first 32 distinct needles of each input, or 96 for an `Array` search, so that a whole allowlist arrives. Each needle that matched has a record beside these, also the element of an `Array` search behind the 256th. The comparisons with other needles count in `other_keys`, by the first record of the input at the site, and for the document as `compare_site_cap`. Of an `Array` search only those with the first 256 elements count. So a helper of the page such as `(a, b) => a === b` tells what each input is compared with. Two inputs of a site are the same when they have the same sources and the same name. The name is that of a parameter of `URLSearchParams`, of a storage item, or of a parameter that a server wrote back, taken from the last 256 steps of the flow. The fields of a message and the parameters that page code parses itself have none, so they count as one input for each set of sources. Comparisons of an input with other inputs count apart from those with constants. A site tells 16 inputs apart, and further ones share the needles of the last.

## Lookups

A `lookup` record is made when page script looks a string up in an object, a `Map` or a `Set`, and the string is an input under the rule of `compare` records ([Comparisons](#comparisons)), message origins and the pref of cookies included. The names of the table are what the code accepts, as the needles of a comparison are.

| `source` | `operation` | Made by |
|---|---|---|
| `object` | `GetElem` | `table[text]`, also as the callee of a call, in a destructuring pattern, in a compound assignment and with `super` |
| `object` | `In` | `text in table` |
| `object` | `HasOwn` | `Object.hasOwn(table, text)` and `Object.prototype.hasOwnProperty` called on the table |
| `Map` | `MapGet`, `MapHas` | `Map.prototype.get` and `has` |
| `Set` | `SetHas` | `Set.prototype.has` |

`key` is null and `excerpt` holds the text, or null for a cookie input. `present` is whether the table has the text, which for `GetElem` and `In` includes all of its prototypes. The fields of its own are:

| Field | Meaning |
|---|---|
| `table` | the name of the function that the table inherits as its `constructor`, such as `Object`, `Map` or a class of the page, at most 64 characters, or else the name of its class in the engine |
| `names` | the first 64 names of the table, each at most 64 characters: its own string keys in their order, then those of its prototypes, so that the methods of a page's class count. The names of `Object.prototype` and of the other prototypes that the page did not make are left out, and so are symbols and the `length`, `name` and `prototype` of a function. For `MapGet`, `MapHas` and `SetHas` they are the string keys of the collection |
| `names_total` | the number of all these names |

Reading the names runs no getter, no proxy trap and no other code of the page. For a proxy that the page made `table` is `Proxy` and the names are those of its target, which its traps may treat in another way. An object of the DOM, such as `window` or a `dataset`, gives no names, and `table` is then the name of its class, such as `Window` or `DOMStringMap`. An element whose class the page defined gives the names of that class. A module namespace object gives its exports. `present` is false when `table[text]` gave `undefined` and the engine cannot tell whether the table has the text without running code, as in a proxy.

There is no record for a text that is an array index, except in a `Map` or a `Set`, for a table without a name, for an array, a typed array, a `String` object or an `arguments` object as the table, and for a lookup in an object that has a name of an attacker, itself or by a prototype, whose `property` record has `input_names`. An object that only holds an input as a value makes both a `property` and a `lookup` record. These make none either: `Reflect.get`, `Reflect.has`, `Object.getOwnPropertyDescriptor`, `propertyIsEnumerable`, `delete`, a write, `Map.prototype.delete` and `Set.prototype.delete`, the methods that compare two sets, such as `isSubsetOf`, a method of a `Map` or a `Set` passed to a builtin, as in `names.filter(allowed.has, allowed)`, and a key that is an object, as in `table[[text]]`. Every tier makes the same records, because compiled code leaves a tainted key to the VM. A place that has seen such a key, also one from a source that is no input, looks all later keys up a few nanoseconds slower.

A `Map` or a `Set` is read up to its 64th name. When a further one follows, `names_total` also counts the keys behind these that are no text. Two tables are the same when their `table`, their first 64 names and the number of names are. A place has one record for each table and result, and further ones for other texts ([Values](#values)). It keeps its first 32 tables, later ones count as `lookup_site_cap`.

## Reflections

A `reflection` record says that a response wrote a request parameter back. It holds `source` `server.reflection`, `key` (the parameter name), `canary` (what was found), `where`, the same string as `operation`, `present` true, `taint_sources` (`server.reflection` when the reflected characters were tainted, below, else empty), `excerpt`, `site` and `tier` null, `input_url` (the request that sent the parameter), `url_echo` true for a path segment that came back as part of a copy of the URL (below), and `seq`. `where` is one of:

| `where` | Found in |
|---|---|
| `Location` | the `Location` header of a redirect response |
| `Refresh` | the `Refresh` header, or the `content` of `<meta http-equiv="refresh">` |
| `Set-Cookie` | a `Set-Cookie` header |
| `text` | network-parsed HTML text outside `<script>` and `<style>`, including `<title>`, `<textarea>` and a `text/plain` document |
| `attribute` | any other attribute value of network-parsed HTML, SVG or MathML |
| `inline script` | the text of a network-parsed HTML or SVG `<script>` of any type |
| `response body` | the text of an external script, or the text or JSON body of a `fetch()` or `XMLHttpRequest` when page script reads it |

Candidates. Query parameters of `http` and `https` requests for documents, frames, scripts, `fetch`, `XMLHttpRequest` and beacons count, and the path segments of documents and frames below. A value qualifies when it is 8 to 512 UTF-8 bytes long, has at least 5 distinct bytes, and has at least two of lowercase letters, uppercase letters, digits and other bytes, or at least 16 bytes with 6 distinct ones, and is not the request's own origin. Words, numbers and short values never qualify. A value with punctuation also gives its longest run of letters, digits, `-` and `_` when that run is at least 16 bytes long with 6 distinct bytes and holds a digit and a letter, or is at least 24 bytes long with 8 distinct bytes and no `-` or `_`. When only that run comes back, `canary` is the run. Values are matched as the parsers deliver them: HTML character references are decoded, while percent escapes, JS escapes and base64 are not.

Path segments. With `tainting.input_reflection.path`, the path segments of a document or frame request are candidates too, at most 16, after the query and within the limit of 32 per URL. The key is `path:<index>`, counting segments from 0 after the leading `/`, empty ones included. A segment loses any `;` parameters and is percent-decoded, `+` staying a plus sign. It qualifies under the rule of query values and must also hold a letter and a digit, so slugs and file names without a digit, such as `post-registration` or `iframe.html`, never do. A path segment that comes back right after a `/`, `\/` or `%2F` that follows the previous segment, or anywhere after one of those when the previous segment is empty or the segment is the first, is part of a copy of the URL, such as a canonical link, a breadcrumb link or router state: its record has `url_echo` true and the characters are never tainted. The previous segment may come back with or without its `;` parameters, percent-encoded or decoded, and the comparison ignores ASCII case, as for `%2f`. Only the last 64 bytes of the previous segment are compared. In inline script text, `&#x2F;`, `&#47;`, `\u002F` and `\x2F` count as separators too. When the same value is a URL echo for one of its segments, it is one for all of them. Relative copies such as `../segment`, double-encoded separators and breadcrumb text that is not a link are not recognized as copies. Other path reflections are tainted like the document's own query values, unless `tainting.input_reflection.path_taint` is off. Path segments are not stored for later requests.

Stored reflections. The parent process keeps the candidates of earlier requests for two hours, per origin attributes (so per container, private browsing and partition) and site (the eTLD+1, or host and port for IP addresses and hosts without a public suffix). A document, and a script, `fetch` or `XMLHttpRequest` whose requester has the same site, is also scanned for those, and their record's `input_url` is the earlier request. A container's candidates go when its data is cleared, as when Playwright closes a context, and all go when a pref turns reflections off.

Delivery. A document's records wait until its document element was inserted and `DOMDocElementInserted` was dispatched, so that listeners installed then receive them. Header reflections of earlier redirect hops reach the landing document. A redirect to another origin drops `Set-Cookie` and `Refresh` reflections, and drops `Location` ones unless `tainting.input_reflection.cross_origin_redirects` is on. A `fetch()` reports nothing for opaque, opaque-redirect and error responses, and no `Set-Cookie` for CORS responses. A failed `XMLHttpRequest` reports nothing. Header reflections of a script, and `Set-Cookie` of an `XMLHttpRequest`, are reported only when the response has the document's origin. A script that redirected to a URL of another origin than the document is not scanned, because the page does not see that URL. Only the first 256 parameters of a URL are looked at. `input_url` keeps its query only when it has the receiving document's origin.

Taint. The reflected characters of HTML text, attribute values, inline and external scripts and `fetch()` and `XMLHttpRequest` text and JSON carry the attacker source `server.reflection` (pref `tainting.source.server.reflection`), with one operation per key that carried the value, whose arguments are the key, `where` and `input_url`. They carry it when the value came in a link an attacker can hand over: the document's own query, or for a script, `fetch` or `XMLHttpRequest` a value that a navigation URL with the same origin attributes (container, private browsing and partition) also carried in its query or fragment, or in its path while `tainting.input_reflection.path` and `tainting.input_reflection.path_taint` are on. Stored reflections are tainted only with `tainting.input_reflection.taint_stored`. So `JSON.parse` of a reflected island or response, and an object literal of a reflected script, give marked objects, and comparing a reflected string makes `compare` records.

Parsing reports no sink for an element with a reflected attribute or for reflected script text, which also hides any other taint they carry, and removing and inserting the same node again reports none either. A clone of such a node reports when it is inserted, including the contents of a `<template>`, and so does an element after page script set one of its run-or-load attributes. Script that passes a reflected value to a sink is reported. String literals in lazily compiled functions, a string literal with the characters of an identifier of the same script, which shares its parser atom, and object-literal keys keep no taint.

While reflections are on, scripts are fetched as source, so the disk cache never hands back a compiled script in place of its text, and a script whose text carries taint is never cached for another document.

Not scanned: workers and their `fetch`, `XMLHttpRequest` and `importScripts()`, responses a service worker answers, `keepalive` fetches, request bodies, the paths of requests other than documents and frames, fragments and headers, HTML comments and `<style>`, `document.write()` and `innerHTML`, standalone XML, SVG and XHTML documents, `view-source:`, `XMLHttpRequest` `document`, `blob` and `arraybuffer` responses, `fetch()` bodies read as streams, blobs or buffers, `204` responses and network error pages, and the headers of cached responses.

## Values

A read, a lookup, an enumeration, a comparison or an error at one place has a record for each different value: a second message, a new fragment or a changed storage item that the same code reads is a new record with an `excerpt` and a count of its own. Values are told apart by a hash of the whole text, so two records of a place can show the same excerpt. Of a text of more than 4096 characters the hash takes the first and the last 2048 and the length. Values that are no text are told apart by their type tag, and those of an enumeration by the names. The same data of a message from another `origin` is another value, and so is the same text from other sources in a comparison. A text that no record shows, that of a cookie in a `property`, `compare`, `lookup` or `throw` record, is not told apart.

A place, which is one key read by one operation at one site, records up to five new values at once and gets room for one more each second. A document records 4096 values beside the first one of each place, with at most 1 MiB between two events and none while its other records hold more than 2 MiB. They take nothing from the budgets below. Reads of the values left out count in `other_values`.

## Cookies

The reads of `document.cookie` and `cookieStore` show the text of a cookie. The other records hide what the page made of one:

- The `excerpt` of a text that carries a cookie source is null, also when the page got the text back from the storage, a message, `history.state` or a `URLSearchParams`, and for a text that is only partly of a cookie, or that a getter or a prototype of the object gives.
- An object that got a cookie as a name or a value keeps that source when the value is overwritten, and so do its copies, its clones and what `JSON.parse` makes of its text. `JSON.stringify` writes the numbers and booleans of such an object with the taint of the cookie, because a number that `JSON.parse` made of a cookie carries none.
- A read whose key came out of a cookie makes no record, as `seen[session]` or `params.get(session)`. While a getter or a trap runs for such a key, the page's own code makes no `property` record either.
- An enumeration leaves such a name out and sets `names_cut`, and an object with such a name makes no `lookup` record.

This holds as far as the taint does. A number that page code makes of a cookie, as `Number(text)`, or takes out of its object or list is a number as any other. The names of an object that gets no mark carry none either, as a function or one behind the 4096 marks of a zone. `localStorage` keeps the taint of its names and values only while the browser holds it in memory. Some time after the last tab of a site was closed, it is read from the disk without taint. So the records of a later visit show a cookie that the page stored there, as a name or as a value.

The pattern of a RegExp that the page built of a cookie is the `key` of a `compare` record. Addresses and names of code are shown as they are. A cookie that the page puts into an address can stand in `document.URL`, `documentURI`, `baseURI` and the `url` of a navigation entry after `history.replaceState`, in `page_url`, `frame_url`, `input_url`, the `filename` of a site, and the `canary` of a `reflection` record. One that names a function or a class can stand in `function` and `table`.

## Errors

A `throw` record says that a builtin threw an error on a tainted text. It is made whether or not the page catches the error. These records come in `throws`, not in `records`, because a reader that does not know the kind would take them for reads. Its `source` is `string`, its `key` null and `present` true. `operation` names the builtin, `error` is the error as `String(error)` gives it, at most 256 characters, and `excerpt` the text. The site is the place of the call.

| `operation` | Made by |
|---|---|
| `JSON.parse` | a text that is no JSON. An error that a reviver throws makes none |
| `decodeURIComponent`, `decodeURI` | a malformed escape sequence |
| `RegExp` | a text that is no pattern, given to `RegExp`, `RegExp.prototype.compile` or a `String.prototype` method that makes a RegExp of it. Wrong flags make none |
| `URL` | a text that is no URL, as the first argument or as the base |

Any taint is enough, also of a source that is no attacker source. Then `taint_sources` is empty. A text with cookie taint has a null `excerpt`, and the `error` of `URL`, whose message holds the text, is only `TypeError`. A place that throws on several texts has a record for each ([Values](#values)).

## What is not recorded

A read is not recorded when there is no script frame, when the reading frame's realm has the system or an expanded principal or is a sandbox, when its script was introduced by the debugger (Playwright's init scripts and `page.evaluate`, DevTools input) or by an `eval` or `Function` in such code, when it runs in a worker debugger's global (Playwright's worker code), while a taint or input report is being dispatched, or when a derived object such as `URLSearchParams` carries no attacker source.

## Budgets

Records are deduplicated on kind, source, operation, key, call site and value ([Values](#values)), with a repeat count. The first record of each distinct (kind, source, key) is kept until a document holds 4096 of them per kind. `property` and `compare` records also distinguish present from absent, including in this distinct-key budget, `property` records their `input_names`, and `compare` records their RegExp flags, their `needle_type`, the other input that they were compared with and whether their input is a cookie input. A known key at another site or operation has a budget of 4096 records, and `compare` records have 4096 of their own. `lookup` records take nothing from any of these: a document records 4096 of them, with at most 1 MiB between two events, and the others count as `lookup_budget`. A `mark` ID gets up to 256 non-distinct property records, shared across copies that inherit that ID, before excess records count as `object_repeat`; this limit does not apply with the test-only `tier_in_key` pref. A zone marks 4096 objects that only hold an input as a value. Objects with a key that an attacker can have chosen, by the rule in [Sources](#sources), and objects with a `server.reflection` value get their mark until the zone has 16384 marked objects. Excess marking attempts count as `zone_mark_cap`. A keyless source keeps the first record of up to 256 sites. Enumerations have 1024 records. A document holds at most 4 MiB. Under pressure excerpts go first, then repeats, then keyless sites, and a distinct key last.

## Taint reports while input reports are on

`__taintreport` then carries `doc` and `seq` from the same counter, and goes to the own window and the parent by the rule above. With input reports off it keeps its old targets. In either case a report that cannot be delivered never throws into the page. In either case the report and its parent copy are objects with a null prototype whose fields are defined, not assigned, so setters or values a page puts on `Object.prototype` can neither change nor drop a field. While `tainting.active` is set, `document.open()` keeps the window's listeners of `__taintreport` and `__inputreport`.

## Workers

A dedicated worker, nested or not, sends its records to its owner window on the main thread from its microtask checkpoint, which delivers them with the window's next event. The relay goes by the owner window's id, so it also arrives after the owner terminates the worker. The counts stay in the worker, so `counts` and `other_values` tell nothing of its later reads. Shared and service workers have no owner window: their records are dropped, and the first drop of each worker logs one console warning with its count.
