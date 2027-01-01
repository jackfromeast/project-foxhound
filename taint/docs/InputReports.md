# Input reports

An input report records a read of an attacker-controllable input by page script: the input, the key the page asked for, whether it was present, and the page frame that read it. Taint reports (`__taintreport`) show where tainted data ends up. Input reports show which inputs a page reads, including the names it asks for and does not find.

## Prefs

| Pref | Default | Effect |
|---|---|---|
| `tainting.input_report.enabled` | `false` | Turns input reports on. Off, each report point costs one load and one branch |
| `tainting.input_objects.enabled` | `true` | Marks attacker-derived plain objects, `Map`, and `Set` instances and reports their lookups when input reports are on |
| `tainting.input_comparisons.enabled` | `true` | Reports comparisons and searches on attacker-tainted strings and message origins as `compare` records when input reports are on |
| `tainting.input_lookups.enabled` | `true` | Reports lookups of attacker-tainted strings in the objects, `Map`s and `Set`s of a page as `lookup` records, with the names that these have, when input reports are on |
| `tainting.undefined_property_lookups.enabled` | `false` | Records each name that code looks up in vain, on any object, as `undefined_property_lookup` records, when input reports are on ([Names that others can supply](#names-that-others-can-supply)). A page runs slower with it |
| `tainting.dom_clobbering_properties.enabled` | `false` | Records each name that an element or a frame supplies or could supply, as `dom_clobbering_property` records, or as `undefined_property_lookup` when nothing has the name, when input reports are on ([Names that others can supply](#names-that-others-can-supply)) |
| `tainting.input_reflection.enabled` | `true` | Records request parameters that a response writes back, as `reflection` records, when input reports are on |
| `tainting.input_reflection.min_length` | `8` | The shortest parameter value, in UTF-8 bytes, that reflection records look for, clamped to 4 to 256 |
| `tainting.input_reflection.cross_origin_redirects` | `false` | Keeps the `Location` reflection of a redirect to another origin, with its `input_url` cut to origin and path |
| `tainting.input_reflection.taint_stored` | `false` | Also taints stored reflections, whose value came in an earlier request |
| `tainting.input_reflection.path` | `true` | Also looks for the path segments of a document or frame request, with the key `path:<index>` |
| `tainting.input_reflection.path_taint` | `true` | Taints reflected path segments under the rules of query values, except URL echoes |
| `tainting.input_comparisons.cookies` | `true` | Also makes compare and lookup records whose input carries only cookie taint, possibly with storage taint, except RegExp runs ([Comparisons](#comparisons)) |
| `tainting.input_report.tier_in_key` | `false` | For tests only. Adds the tier of the reading frame to the dedup key |

Input reports need `tainting.active`. Object marking and property records need all three of `tainting.active`, `tainting.input_report.enabled` and `tainting.input_objects.enabled`, and compare records `tainting.input_comparisons.enabled` in place of the last, and lookup records `tainting.input_lookups.enabled`. The records of names that others can supply need the first two and the pref of their kind. Changes to these prefs take effect at runtime. Enabling object marking, compare records, lookup records or records of names that others can supply flushes JIT code and caches on the main thread and in dedicated workers so warmed paths use the recording hooks. Disabling them stops subsequent object marking, property records, compare records and lookup records.

## The event

Records are kept per global and delivered once per microtask as a trusted `CustomEvent` named `__inputreport`, dispatched from C++ on the reading document's window. An `about:`, `data:` or `javascript:` document (`srcdoc` is `about:srcdoc`) whose parent's principal covers its own also gets a copy dispatched on the parent window, with `subframe` true. A consumer that runs in every frame dedupes the copies on `doc` and `seq`.

`seq` is unique in the process and rises with the time at which a record was made. It has gaps, since the steps of flows take their numbers out of the same counter ([TaintFlow.md](TaintFlow.md#when-a-step-ran)).

Records still pending when a document is hidden, as when its frame is removed, are delivered before its `pagehide` event, and the records of `pagehide` and `unload` handlers after the `unload` event. A flush never runs listeners inside a navigation: a `location` setter returns before any listener runs, and the records arrive at the next microtask checkpoint.

`detail`, its records and every object in them have a null prototype, so values or setters a page puts on `Object.prototype` never show through as fields. `detail` holds:

| Field | Meaning |
|---|---|
| `records` | the new records, in `seq` order, except those of the next two lists |
| `throws` | the new records of kind `throw`, in `seq` order ([Errors](#errors)) |
| `compared_inputs` | the new `compare` records of two inputs, in `seq` order ([Two inputs](#two-inputs)). Only in an event that has some |
| `counts` | `[seq, n]` for records whose repeat count grew since the last event. A record counts the reads of its own value ([Values](#values)) |
| `times` | `[seq, when, of, stack, from, beside]` for repeats of a record, in their order: the number of the moment at which the same value came again, the step that it came out of then, which is another one when another input had an equal text, who called the code then ([Callers](#callers)), where the text was cut out then ([Where a text stood](#where-a-text-stood)), and the last steps of its other parts ([How a text was made](#how-a-text-was-made)). The last two are only there when they are known, and `from` is null when only `beside` is. `of` is null when no number of a step is known, and `stack` when there was no room for the callers. Not all repeats are told ([Values](#values)). Only in an event that has some |
| `other_values` | `[seq, n]` for places with reads of values that have no record, when `n` grew. `seq` is the first record of the place. A build without this list has one record for all values of a place |
| `other_keys` | `[seq, n]` for places that compared an input with needles that have no record, when the number `n` of these comparisons grew. `seq` is the first record of the input at the place ([Comparisons](#comparisons)). Only in an event that has some |
| `other_inputs` | `[seq, n]` for places that compared more inputs than they tell apart, when the number `n` of comparisons of the further inputs that have no record grew. `seq` is the first record of a further input, and `n` counts those that have its sources. Only in an event that has some |
| `other_callers` | `[seq, stack]` for reads of a name, searches for one and checks of who sent a message that made no record and came from callers that no record tells. `seq` is the first record of the name at the place ([Callers](#callers)). Only in an event that has some |
| `stacks` | `[stack, [place, …]]` for each new list of callers, the nearest first ([Callers](#callers)). Only in an event that has some |
| `steps` | `[of, {operation, arguments, place, after, runs, gap, repeats, from}]` for each new step of a text that code tested ([How a text was made](#how-a-text-was-made)). Only in an event that has some |
| `places` | `[place, {…}]` for each new place in these lists, of a step or of an `origin_site`, with the fields of a `site`. Only in an event that has some |
| `undefined_property_lookups` | the new records of names that nothing has, in `seq` order ([Names that others can supply](#names-that-others-can-supply)). Only in an event that has some |
| `dom_clobbering_properties` | the new records of names that something has and an element or a frame could take or did take, in `seq` order. Only in an event that has some |
| `other_names` | `[seq, n]` for places that computed more names than have a record, when the number `n` of the others grew. `seq` is the first record of the place. Only in an event that has some |
| `other_places` | `[seq, n]` for names of a document or a form, and fields of a property descriptor, that were asked at more places than have a record, when the number `n` of the others grew. `seq` is the first record of the name. Only in an event that has some |
| `dropped` | cumulative counts per reason, of which `object_names_cap`, `reflection_values`, `compared_inputs_budget`, `senders`, `stored_inputs`, `callers`, `steps` and those of [names that others can supply](#names-that-others-can-supply) are only there when they are not 0: `excerpt`, `repeat`, `object_repeat`, `keyless_site`, `kind_budget`, `distinct_key`, `bytes`, `dedup_table`, `zone_mark_cap`, `object_names_cap` (objects with more names of inputs than they can tell, see [Names of an object](#names-of-an-object)), `compare_site_cap`, `lookup_site_cap`, `lookup_budget`, `reflection_values` (values of an address that the answer was not searched for, see [Reflections](#reflections)), `compared_inputs_budget` (comparisons of [two inputs](#two-inputs) behind their budget), `senders` (senders of messages that were forgotten, see [Senders of messages](#senders-of-messages)), `stored_inputs` (values of `localStorage` whose inputs were forgotten for a limit when this document wrote one, see [Taint flows](./TaintFlow.md)), `callers` (names at a place with more different callers than are told, and lists of callers without room, see [Callers](#callers)), `oom` (a record that could not be stored, or a batch whose event could not be built), `no_window` (records of a document that is gone when they are flushed) |
| `doc` | a random id of the reading document, as a decimal string |
| `frame_url` | the reading document's URL |
| `page_url` | the top document's URL when its principal covers the reader's, else null |
| `workers` | the `worker_url` of each dedicated worker with records in this batch. A record's `worker` indexes this batch's list |
| `sender_checks` | the new records of comparisons of `event.source`, in `seq` order ([Senders of messages](#senders-of-messages)). Only in an event that has some |
| `subframe` | true on the copy dispatched on the parent |

A record of a name that others can supply has [fields of its own](#names-that-others-can-supply). Any other holds `kind` (`read`, `enumerate`, `property`, `compare`, `lookup`, `reflection` or `throw`), `source`, `operation`, `key` (null for a whole-value read), `names` (the names that an enumeration lists or that the table of a lookup has), `names_cut` (true when one of them was cut, and for an enumeration also when names were left out), `present`, `count` (the number of values of a read that returns several, such as `getAll`, where `present` means at least one), `value_match` (for `URLSearchParams.has(name, value)`), `taint_sources` (the attacker sources of the value or object, and for a compare or lookup record of a message origin the compare-only source `MessageEvent.origin`), `excerpt` (an untainted copy of at most 128 characters of a string value), `excerpt_at` (where the excerpt begins, absent when that is the start of the value: the excerpt of a compare or lookup record whose first input character is the 65th or a later one begins 32 characters before it, and none ends within a character of two units), `site` (`filename`, `line`, `pos`, `function`, `scripthash`, `scriptline`, and `scriptcolumn` when the script does not begin its line, as behind a tag of a page: in that line `pos - scriptcolumn` is the same however long the text before the script is), `stack` (the number of the places below `site`, see [Callers](#callers)), `tier`, `input_url` (when the input belongs to another document), `worker` (an index into this batch's `workers`), `seq`, and `of` and `other_of` ([Whose text it was](#whose-text-it-was)). A `property` record also holds `mark` (a numeric marked-object identifier), `via` (how the object received its mark) and `input_names` (true when an attacker can have chosen a key of the object, by the rule in [Sources](#sources), and false when the object only holds an input as a value, so that its names are words of the page). For a `property` record, `excerpt` is null whenever `taint_sources` includes `document.cookie` or `cookieStore.get`, even if the object has other attacker sources. A `compare` record is described in [Comparisons](#comparisons), a `lookup` record in [Lookups](#lookups), a `reflection` record in [Reflections](#reflections), and a `throw` record in [Errors](#errors).

`site.pos` is the column the script's line table gives for the reading instruction, the same in every tier. A method call has the column of the method's name. A getter read in an expression, after a call or an operator or as an argument, has the column of the start of its member expression. On the right of an assignment it has no column entry of its own and takes the last one before it: the call in the target, as in `document.getElementById('o').textContent = location.hash`, where the read of `location.hash` has the column of `getElementById`, or without a call the start of the statement, as in `o.innerHTML = location.search`.

## Sources

WebIDL reads are reported by the C++ method the binding calls. Plain-object property lookups and `Map` and `Set` lookups are reported by the JS engine. Every JIT tier reports both.

| Source | Operations | `present` |
|---|---|---|
| `URLSearchParams` (also through `URL.searchParams`) | `get`, `getAll`, `has`, `delete`, `set` with the key, `size`, `toString`, and `iterate` (an enumeration of the keys, for every iteration and `forEach`) | the key exists. `getAll`: at least one value. `size`, `toString`, `iterate`: at least one entry |
| `location.href`, `location.origin`, `location.protocol`, `location.host`, `location.hostname`, `location.port`, `location.pathname`, `location.search`, `location.hash` | `get` with no key. `toString()` and `String(location)` report as `location.href` | the value is not empty |
| `document.URL`, `document.documentURI`, `document.baseURI` (also `node.baseURI`), `document.referrer`, `document.cookie` | `get` with no key. `document.URL` has its own entry, though its value's taint source is `document.documentURI`. A `data:` document's empty cookie string is reported, a sandboxed document's `document.cookie` throws and is not | the value is not empty |
| `window.name` | `get` with no key. A read of another window's name goes to the reader, with `input_url` | the name is not empty |
| `URL`, and `Link` for `<a>` and `<area>` | the member as the operation (`href`, `origin`, `protocol`, `username`, `password`, `host`, `hostname`, `port`, `pathname`, `search`, `hash`), no key. `toString()` and `toJSON()` report as `href`. An input only when the value, or else the whole URL, carries an attacker source. Then `origin`, `protocol`, `host` and `hostname` name `location.origin` when they are those of the page's own address | the value is not empty |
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

A plain object is marked when an attacker-tainted string supplies a property key or value, or when `JSON.parse` reads attacker-tainted JSON. `Object.assign` and object spread or rest share the source's mark ID with a newly marked destination and set `via` to `assign` or `spread`. `Object.defineProperties` does the same with `via: "key"`. Copying into a previously marked destination preserves its mark ID and `via`. Copying an object onto itself does not replace its own mark ID or `via`. A `Map` is marked when an attacker-tainted string is inserted as a key or value through `set`, `getOrInsert`, `getOrInsertComputed`, `new Map(iterable)`, `Map.groupBy`, `JS::MapSet`, or `JS::MapGetOrInsert`, or when constructed from a marked `Map`. A `Set` is marked when an attacker-tainted string is inserted through `add`, `new Set(iterable)`, or `JS::SetAdd`, or when derived from a marked `Set` through `new Set(set)`, `union`, `intersection`, `difference`, or `symmetricDifference` (with `union`, `intersection`, and `symmetricDifference` also propagating marks from a marked `Set` or `Map` argument). Tainted expando property writes and `Object.assign` from a marked object can also mark a `Map` or `Set`, though expando property reads on `Map` and `Set` are not reported. Internal lookups inside `Map.groupBy` and `Set.prototype` set methods are suppressed so they do not emit spurious `MapGet`, `MapHas`, or `SetHas` records. Non-string, non-int32 keys on `Map` and `Set` are skipped. Structured cloning writes `SCTAG_INPUT_OBJECT_MARK` (`0xFFFF7F01`) outside IndexedDB scope (`DifferentProcessForIndexedDB`) to preserve marks on empty and non-string plain objects, `Map`, and `Set` instances across `structuredClone`, `postMessage`, `history.replaceState`, and `navigation.updateCurrentEntry`. The names and keys that an input wrote are strings with taint in every clone, and mark the object that is read, so they do so in IndexedDB as well, where the buffers omit the mark. A sink that sends an object, such as `window.postMessage`, reports these names too. `MessageEvent.data` marks plain-object, `Map`, and `Set` containers, but not those of a message between the page and a dedicated worker that it started, which nobody else can send. `Object.fromEntries`, `Object.groupBy`, and `Object.defineProperty` also recognize tainted keys. Reads through a marked prototype are reported, and `Object.create` with a marked prototype shares the prototype's mark ID with `via: "proto"`. When an attacker can have chosen one of its keys, a marked object says which of them an input wrote ([Names of an object](#names-of-an-object)). An attacker can have chosen a key of an object that got a tainted key, of a message, of a structured clone, of an object in a JSON text whose `{` or a name of which is tainted, and of a copy of any of these. The keys of an object that only holds a tainted value are words of the page and stay without taint. Arrays, DOM objects, proxies, weak collections, and iterators are not marked as input objects. An object whose only names are `value` and `done`, as an iterator gives it for each character of a tainted text, is not marked by its value.

A hashchange event's `newURL` and `oldURL` are the taint source `HashChangeEvent`, marked when the event is created, but their reads are not reported, because the event's getters are generated.

The origin at the start of the page's own address has the source `location.origin`, which is no attacker source, because whoever links to a page chooses only what stands behind it. So `location.href.split("/")[2] === "www.example.org"` makes no compare record, and a sink that gets only this part reports `location.origin`. Path, query and fragment keep the source of the address. This holds for `location.href`, `document.documentURI` (also of `document.URL`), `document.baseURI`, `NavigationHistoryEntry.url`, `NavigationDestination.url`, `HashChangeEvent` and `WorkerLocation.href`, also in a page that a sandbox gave an opaque origin. The whole address has its own source when it is on another origin than the page, when it is no `http` or `https` address, such as `blob:`, `data:` and `about:srcdoc`, when it has a user name or password, and when an attacker source has already marked its origin, as after `history.replaceState` with a URL from a message. With `tainting.source.location.origin` off the origin has no taint, and each step on an address carries one range in place of two, which is cheaper. Whether a link can choose a part of the host, as on a site that answers on every subdomain, the browser does not know: a canary token in the host is still reported at a sink. Two pages on subdomains of one site that both set `document.domain` can read each other's address, and its origin is `location.origin` for both, also when the reading page chose the subdomain.

The `tainting.source.*` prefs gate the taint of a source, not its reports: with `tainting.source.location.search` off, reads of `location.search` are still reported, with empty `taint_sources`, but a `URLSearchParams` built from it carries no attacker source, so its misses are not reported.

### Names of an object

The engine keeps a property name, and a string that is a key of a `Map` or an item of a `Set`, as an atom, which has no taint. So a marked object has a table of the names that an input wrote (`InputNames` in `js/src/vm/InputObject.h`), with the characters that came out of an input and their flow. `Object.keys`, `Object.entries`, `Object.getOwnPropertyNames`, `Reflect.ownKeys`, `for...in` and the iterators of a `Map` and a `Set` give a copy with this taint for such a name, and the atom for every other one.

1. Only the characters that an input wrote have taint. In the name `"own" + input` the first three have none.
2. A name belongs to whoever wrote it first. After `object = {home: 1}` a write to `object[input]` marks no name when the input is `home`, and neither does an equal key that a `Map` has already. The object itself is marked, since the input could have been another name.
3. A copy by spread, rest, `Object.assign` or `Object.defineProperties` has the taint of the names that it got from its source, and of no other ones.
4. A key that a `Map` or a `Set` deletes leaves the table. A property name stays in it, so an equal name that the page writes after a `delete` still has the taint, and it counts for the 256 below. The result of `a.intersection(b)` has the table of both sets, also for the keys that it did not get.
5. When an input wrote the whole object, as in a message or a parsed text whose `{` is tainted, each name counts as one of that input, also one that the page adds later. The copy `{...message, own: 1}` is not such an object, so `own` has no taint there. The copy of such an object that comes out of IndexedDB has only the names that were stored.
6. The names of an object with the same sources share the flow of the first of them, so another one can show steps that it did not take. With a flow for each name an input that comes later could find no room (rule 8), and then each name would count as one of an input.
7. A JSON text has these names with their taint, and `JSON.parse` finds each of them there and adds its step. For an object that an input wrote as a whole, `JSON.stringify` also leaves the flow on the `{`, where only `JSON.parse` sees it: sinks, `taint` and records do not. Only a text with such an object of a cookie counts as one of a cookie.
8. An object tells 256 names and 32 sets of sources, and 32 parts of each name. What lies behind these parts counts as one with the last of them. When an object gets more names, each of its names counts as one of an input, and `object_names_cap` counts the object. The same happens when there is no memory for the names.
9. A write to a proxy of the page marks the object behind it, when this object has the name then. A write to an object of another compartment tells no name.

The browser asks an object for these names as well, when one of its functions takes a list of names and values, such as `new URLSearchParams(object)` and `new Headers(object)`. The names of the attributes of an element are atoms and have no taint, so `dataset[input] = value` and `setAttribute(input, value)` lose it.

Names, keys of a `Map` and items of a `Set` have taint only while input reports and `tainting.input_objects.enabled` are on.

## Comparisons

A `compare` record is made when page script compares or searches two strings, and one of them carries an attacker source that is not only `localStorage.getItem`, `sessionStorage.getItem` or `StorageEvent`, or the compare-only source `MessageEvent.origin`. An input whose sources are `document.cookie` or `cookieStore.get`, with or without storage ones, is a cookie input: it makes records only while `tainting.input_comparisons.cookies` is on, and never in a RegExp run, because its pattern can hold a piece of a cookie that carries no taint, such as a number. A cookie input's records have a null `excerpt` and are kept apart from other inputs' records in dedup and in the needle cap of their site. Their `key` is a string without attacker taint, which for an equal pair or a found search is, or is part of, the cookie value. The other string is the needle and becomes the `key`, or for a search or a RegExp the receiver or input is the tainted string and the search string or the RegExp's `source` is the `key`. A needle can be an input too ([Two inputs](#two-inputs)). A RegExp keeps the taint of the text that it was made of, so one that is built from attacker or cookie text is such a needle. A structured clone of a RegExp loses it. Empty needles and a string compared with itself make no record. `present` is whether the two strings were equal, also for `!==` and `!=`, whether a search found its needle, or whether a RegExp matched. A search that code began at a position of the text has it as `position` when the answer can be another one for the whole text: when it found nothing, and always for `startsWith` and `endsWith`. For `endsWith` it is where the searched part ends, and for `lastIndexOf` the last place where the needle can begin. Searches of the whole text have none, and neither has one whose position is no number, as `"3"`. Records with and without it are different ones. Later searches of the same needle at the place from other positions only count. And `excerpt` is an untainted copy of the tainted string for equal and unequal strings alike, null when it carries cookie taint. Every tier makes the same records, and in Ion a record has the comparison's own position.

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
| `other_excerpt` | an untainted copy of the string that the input was compared with, cut as `excerpt` is, or null when it carries `document.cookie` or `cookieStore.get`, or when the document's records hold more than 2 MiB. So only `other_sources` tells that a comparison is one of two inputs |
| `other_excerpt_at` | where `other_excerpt` begins, as `excerpt_at` |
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

Comparisons inside self-hosted code make no record, except where a page method uses them as listed above. So a `String.prototype` search passed to an Array method, as in `names.map(String.prototype.indexOf, input)`, makes no record, while a RegExp method passed the same way records under its own name. The reverse direction of a search, as in `'a,b'.includes(tainted)`, makes no record. Neither do `localeCompare()`, `Intl.Collator`, `<` and `>` of two strings: nearly all of them sort, so their other string is seldom a value that code waits for.

A site, the reading frame's script position whatever the tier, keeps the first 32 distinct needles of each input, or 96 for an `Array` search, so that a whole allowlist arrives. Beside these, 32 more needles that matched have a record, also the element of an `Array` search behind the 256th. The comparisons with other needles count in `other_keys`, by the first record of the input at the site, and for the document as `compare_site_cap`. An `Array` search looks at the first 256 elements and at the one that matched, and does not count the others. When the array holds inputs, each of them has its records, but behind the 256th element only the one that matched. So a helper of the page such as `(a, b) => a === b` tells what each input is compared with. Two inputs of a site are the same when they have the same sources and the same text, which is what a record shows of an input. So two parameters, cookies or fields of a message with other texts have needles of their own, however the page got them, and one whose text changes is another input. The texts of cookies are told apart too, and stay out of the records. Comparisons of an input with other inputs count apart from those with constants, and there only the sources tell inputs apart. A site tells 16 inputs apart. Behind them all inputs with the same sources share 32 needles and as many matches, and have a record for a needle that they had before only while the place has room ([Values](#values)). So a place that sees a new text of one source at each call, as a scanner or a search box makes, still tells what another source is compared with. The comparisons that these leave out count in `other_inputs`, for each set of sources.

A search for an input in a text of the storage or of a cookie, such as `localStorage.seen.includes(id)`, makes no record, because the searched text is always the input.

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

## Names that others can supply

Code that asks for a name that nothing has gets `undefined`, and often goes on with a default. Who can write into the `Object.prototype` of the page gives it a value instead (prototype pollution). A name that is asked on a window, a document or a form can also come from an element of the page with that `id` or `name` (DOM clobbering). These records tell which names a page asks for in this way, and where. They need no input, and their two prefs are off by default.

| Kind | Pref | Made when |
|---|---|---|
| `undefined_property_lookup` | `tainting.undefined_property_lookups.enabled` | nothing had the name, up to `Object.prototype` |
| `dom_clobbering_property` | `tainting.dom_clobbering_properties.enabled` | something had it, and that was an element or a frame, or one of these would come before it |

With the second pref alone there are also `undefined_property_lookup` records, but only of names that an element or a frame could supply. Then only documents, forms and lists of elements get slower. Each record has these fields:

| Field | Meaning |
|---|---|
| `operation` | `GetProp` (`o.name`, also in a destructuring pattern), `GetElem` (`o[name]`), `In` (`name in o`), `Name` (a bare name, also after `typeof`), `ForIn` (a loop over the names of an object), or `Call`: a function of the engine or the browser, called at `site`, asked for the name |
| `key` | the name. Null for `ForIn`: such a loop lists every name that others add to `Object.prototype` |
| `table` | the class of the object that was asked, as in [lookup records](#lookups), such as `Window`, `HTMLAnchorElement` or `Object` |
| `through` | who could supply the name, by what the lookup asks: a list of `elements`, `frames` and `Object.prototype`. A `dom_clobbering_property` never has the last one |
| `answered_by` | only of a `dom_clobbering_property`: `element`, `frame`, or null when it was something that these come before, such as the document's own `currentScript` |
| `options` | the name of the dictionary, such as `RequestInit`, when a function of the browser read it out of options of the page, and `PropertyDescriptor` for a field of one, as `Object.defineProperty` asks for |
| `site`, `tier`, `stack`, `worker`, `seq` | as in other records. Later callers come in `other_callers` ([Callers](#callers)) |

**Where elements and frames are asked.** On a window behind the names that it and its prototypes have. So a variable of a script cannot be taken: `var settings = settings || {}` makes a property of the window before it asks, and makes no record, while `window.settings = window.settings || {}` does. On a document and a form before their own names, so every name that code asks for there has a record, found or not, except those that no element can take, such as `document.location` and what the page itself has set. On an `HTMLCollection` and its kinds behind the own names. A form and these lists ask only elements, no frames. Code in an attribute, as in `onclick="start()"`, asks its element, the form of that and the document before the window. So an element can also take a function that the page has defined, and such a name has a record with `table` `HTMLDocument`.

**Another browser can answer in another way.** A record tells what this one asked.

- Of two elements with one `id`, `window.settings` is the first one here and a list of both in Chrome. A lookup such as `settings.url` is then asked on an element here, whose record has the class of the element as `table` and only `Object.prototype` in `through`, while in Chrome the `name` of the second element answers it. Two elements with one `name` give a list here too.
- On a document only an `img`, `form`, `iframe`, `embed` or `object` counts by its `name`, and an `object` also by its `id`, as does an `img` that has a `name`. By the standard not every `embed` and `object` counts, and here each does. An `a` counts on a window by its `id`, and on a document not at all.
- In a Nightly build of this browser no element takes a name that `document` has itself (`dom.document.name_getter_prevent_shadowing.enabled`). In other builds it does.
- `window.child.name` of a frame from another origin throws, and makes no record.

**What is left out.** Names that are numbers, as in `list[5]` behind the end or `list[-1]`, because lists ask for those all the time, and symbols, which no text supplies. A name that is an input itself, which has a `lookup` record. A name that came out of a cookie, when its taint says so. What only asks an object itself, as `Object.hasOwn`, `Object.keys` and a spread do. The methods that the engine looks for by itself, because it takes only functions there: `then` of a value that a promise gets, `toJSON`, `return` of an iterator when a loop ends, and the traps of a `Proxy` handler. When code of the page asks for one of these names it has a record, and also in some functions of the engine, as `then` in `Promise.prototype.catch` and `return` in `new Map(5)`. A question of `in` on a document that is answered with true makes none.

Every tier makes the same records. While the first pref is on no stub and no cache keeps the answer "missing", so each such lookup goes to the VM, where one from a known stack is told by its hash.

**Limits.** A name at a place has one record for each class of objects that ask elements, one for elements and one for all other objects, each type of options and each answer. A document has room for 32,768 records of names that only `Object.prototype` could supply, for as many that elements could supply, and for as many of the other kind, each with at most 32 MiB between two events. What has no room counts in `dropped` as `undefined_property_lookups` and `dom_clobbering_properties`, each name at a place once, up to 65,536 of them. A place that computes names has the first 64, and behind these there are 64 more for each three nearest callers, and as many for code without a caller, as in a timer (`undefined_names_cap`, and `other_names`). So a function that reads all settings of a page tells them all, also when it has two more steps of its own, as `get()` and `baseGet()`, and when a cache was filled there before. A name that a document or a form has itself has the first 32 places (`clobbering_places_cap`, and `other_places`). So has each field of a property descriptor (`undefined_places_cap`), because pages make properties everywhere. Of the others a place or a name counts up to 4,096. There is room for 65,536 stacks of theirs, with at most 64 MiB between two events, and as in other records for 8 at a name of a place (`name_lookup_callers`). None of this takes room from other records.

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
| `response header` | the value of a header of a `fetch()` or `XMLHttpRequest`, when page script reads it with `getResponseHeader()`, `getAllResponseHeaders()`, `headers.get()` or a walk through `headers`. The names are not searched. A `Refresh` header that the page reads has a record of both kinds |

Candidates. Query parameters of `http` and `https` requests for documents, frames, scripts, `fetch`, `XMLHttpRequest` and beacons count, and the path segments of documents and frames below. A value qualifies when it is 8 to 512 UTF-8 bytes long, has at least 5 distinct bytes, and has at least two of lowercase letters, uppercase letters, digits and other bytes, or at least 16 bytes with 6 distinct ones, and is not the request's own origin. Words, numbers and short values never qualify. A value with punctuation also gives its longest run of letters, digits, `-` and `_` when that run is at least 16 bytes long with 6 distinct bytes and holds a digit and a letter, or is at least 24 bytes long with 8 distinct bytes and no `-` or `_`. When only that run comes back, `canary` is the run. A parameter that carries an address with a query, an `http` or `https` one or a path, also gives those values of that query that qualify and hold a letter and a digit, as a path segment must: the key of `q` in `next` is `next.q`. Only one level is taken apart, and an address of more than 512 bytes gives its values though it is not searched for itself. They go behind the values of the request and of its path within the limit of 128, and are not kept for later pages. When the whole address comes back, only the parameter has a record. Values are matched as the parsers deliver them: HTML character references are decoded, while percent escapes, JS escapes and base64 are not.

Path segments. With `tainting.input_reflection.path`, the path segments of a document or frame request are candidates too, at most 16, after the query and within the limit of 128 per URL. The key is `path:<index>`, counting segments from 0 after the leading `/`, empty ones included. A segment loses any `;` parameters and is percent-decoded, `+` staying a plus sign. It qualifies under the rule of query values and must also hold a letter and a digit, so slugs and file names without a digit, such as `post-registration` or `iframe.html`, never do. A path segment that comes back right after a `/`, `\/` or `%2F` that follows the previous segment, or anywhere after one of those when the previous segment is empty or the segment is the first, is part of a copy of the URL, such as a canonical link, a breadcrumb link or router state: its record has `url_echo` true and the characters are never tainted. The previous segment may come back with or without its `;` parameters, percent-encoded or decoded, and the comparison ignores ASCII case, as for `%2f`. Only the last 64 bytes of the previous segment are compared. In inline script text, `&#x2F;`, `&#47;`, `\u002F` and `\x2F` count as separators too. When the same value is a URL echo for one of its segments, it is one for all of them. Relative copies such as `../segment`, double-encoded separators and breadcrumb text that is not a link are not recognized as copies. Other path reflections are tainted like the document's own query values, unless `tainting.input_reflection.path_taint` is off. Path segments are not stored for later requests.

Stored reflections. The parent process keeps the candidates of earlier requests for two hours, per origin attributes (so per container, private browsing and partition) and site (the scheme and the eTLD+1, or host and port for IP addresses and hosts without a public suffix). A document, and a script, `fetch` or `XMLHttpRequest` whose requester has the same site, is also scanned for the 128 most recent of those, and their record's `input_url` is the earlier request. A container's candidates go when its data is cleared, as when Playwright closes a context, and all go when a pref turns reflections off.

**Which process gets stored candidates.** A process says itself for which page it asks, and one that somebody has taken over can lie. So the parent compares the site, the container and private browsing with the name that it gave the process (`ReflectionProcessCanHold()`). What the name does not tell stays open. So a process that was taken over can still ask for the candidates of:

| Process | Whose |
|---|---|
| `webIsolated`, `webServiceWorker`, and `webCOOP+COEP` of a cross-origin isolated page while the browser has site isolation on | its own site, in its own container and private or normal window, below any top page |
| `web`, which many sites share: without site isolation, also in a single window without it, and with a `fission.webContentIsolationStrategy` of 0 or 2 | any site in its own container and private or normal window, also what a window with site isolation has sent |
| `webCOOP+COEP` when the browser has site isolation off, since frames of other sites are in it, also in a single window that has it on | as `web` |
| `file`, `extension`, `privilegedabout` and `privilegedmozilla`, whose names are not compared | any site, container and window |

In a single window without site isolation, in a browser that has it on, a frame of another site in a cross-origin isolated page gets no stored candidates. That loses reflections and gives nothing away.

Delivery. A document's records wait until its document element was inserted and `DOMDocElementInserted` was dispatched, so that listeners installed then receive them. Header reflections of earlier redirect hops reach the landing document. A redirect to another origin drops `Set-Cookie` and `Refresh` reflections, and drops `Location` ones unless `tainting.input_reflection.cross_origin_redirects` is on. A `fetch()` reports nothing for opaque, opaque-redirect and error responses, and no `Set-Cookie` for CORS responses. A failed `XMLHttpRequest` reports nothing. Header reflections of a script, and `Set-Cookie` of an `XMLHttpRequest`, are reported only when the response has the document's origin. A script that redirected to a URL of another origin than the document is not scanned, because the page does not see that URL. A response is searched for the first 128 values of its URL that qualify, among the first 256 parameters. The values left out count as `reflection_values` in `dropped`, and so do values of more than 512 bytes, the path segments beyond the 16th that qualifies, all parameters behind the 256th, and what the headers of a redirect were not searched for. The texts of a document are searched up to 8 MiB, and each further one counts as `kind_budget`. Not counted are the matches behind the 1024th in one text, and the values behind the 128th in a fragment, whose reflection in a script or a `fetch` response then has a record without taint. `input_url` keeps its query only when it has the receiving document's origin.

Taint. The reflected characters of HTML text, attribute values, inline and external scripts and `fetch()` and `XMLHttpRequest` text, JSON and headers carry the attacker source `server.reflection` (pref `tainting.source.server.reflection`), with one operation per key that carried the value, whose arguments are the key, `where` and `input_url`. They carry it when the value came in a link an attacker can hand over: the document's own query, or for a script, `fetch` or `XMLHttpRequest` a value that a navigation URL with the same origin attributes (container, private browsing and partition) also carried in its query or fragment, or in its path while `tainting.input_reflection.path` and `tainting.input_reflection.path_taint` are on. Stored reflections are tainted only with `tainting.input_reflection.taint_stored`. So `JSON.parse` of a reflected island or response, and an object literal of a reflected script, give marked objects, and comparing a reflected string makes `compare` records.

Parsing reports no sink for an element with a reflected attribute or for reflected script text, which also hides any other taint they carry, and removing and inserting the same node again reports none either. A clone of such a node reports when it is inserted, including the contents of a `<template>`, and so does an element after page script set one of its run-or-load attributes. Script that passes a reflected value to a sink is reported. Object-literal keys keep no taint.

While reflections are on, scripts are fetched as source, so the disk cache never hands back a compiled script in place of its text, and a script whose text carries taint is never cached for another document.

Not scanned: the `XMLHttpRequest` and `importScripts()` of workers, responses a service worker answers to anything but `fetch()` and `XMLHttpRequest`, request bodies, the paths of requests other than documents and frames, fragments and headers, HTML comments and `<style>`, `document.write()` and `innerHTML`, standalone XML, SVG and XHTML documents, `view-source:`, `XMLHttpRequest` `document` responses, `204` responses and network error pages, and the `Location`, `Refresh` and `Set-Cookie` headers of cached responses. The `fetch()` of a worker is scanned and gives taint, but no record, since a worker has no document that takes it. So the parent process sends it only the values that give taint, and not those of earlier requests. The address in the flow has no query there. A `fetch()` body that is read with `arrayBuffer()`, `bytes()` or `blob()` or as a stream, and an `XMLHttpRequest` with `arraybuffer` or `blob`, are scanned as bytes, and what `TextDecoder` makes of them has the taint of the reflected characters. That holds up to 1 MB. A longer body gives neither taint nor a record. See [Bytes](TaintFlow.md#bytes) for what happens to the bytes.

## Callers

Many pages read all their parameters through one function, such as `getParam(name)`, and test them in another, such as `isAllowed(url)`, so that `site` is the same for each of them. `stack` tells who called that function. It is a number, and the event that has it first tells in `stacks` and `places` what it stands for:

```js
function isGood(text) { return text === "good"; }          // the site of the record
function show(name) { if (isGood(params.get(name))) {} }
show("mode");
```
```text
record:  {kind: "compare", key: "good", stack: 31, …}
stacks:  [[31, [29, 30]]]
places:  [[29, {function: "show", line: 2, …}], [30, {function: "", line: 3, …}]]
```

A document tells each stack and each place once, and so does each of its workers, so a reader keeps them. One that begins to listen later does not know those that were told before. The numbers are of the same counter as `seq`. A stack has up to 8 places, the nearest first, and an empty list when no code of the page stands below. Two records with the same `stack` had the same callers, which can have called twice. Each record with a `site` has a `stack`. A sink needs none, since its report has the whole `stack` of its own form.

A document has room for 16,384 stacks, with at most 4 MiB of new ones between two events. A record without room for its callers has no `stack` and counts as `callers` in `dropped`.

A record is sent once, but the same value can come again by other callers. `times` tells those of the repeats that it has, which are the first ones whoever called ([Values](#values)), so callers that came behind them can be missing without a count. Some records tell each further caller, in `other_callers`: a `read` with a `key`, a check of who sent a message, and a `compare` that searches a text, as `includes`, `indexOf`, `split` or a RegExp does, for a `key` that holds a `=` and something else. So a function that looks for a parameter in the whole of an address, as by `search.indexOf(name + "=")` or `new RegExp("[?&]" + name + "=([^&]*)")`, tells its callers too. One that splits the address and compares each name, as in `pair[0] === name`, does not. Each name at each place has up to 8 different stacks, those of its records included, so a place that reads 60 names tells the callers of all of them. Two stacks are the same when all their places are, also when the code was made anew in between, as by `eval`. When a ninth one comes, the name counts once as `callers` in `dropped`, and its callers are not looked at any more.

**Checks of who sent a message.** They have a place of their own, also in a helper that compares other inputs with the same text, so each stack under the `seq` of such a record is of a check. Many pages compare the origin in a helper of another script, as in `doOriginsMatch(allowed, e.origin)`, and what counts is which listener asked. So the stacks of these records are made in another way: a `compare` and a `lookup` of the `MessageEvent.origin`, and the records in `sender_checks`. Of one with 8 places the last one is that of the outermost frame, which is the listener, and the others are the 7 nearest. Frames between them are left out then. When the page has put a wrapper around its listeners, that is the outermost one, and the listener stands before it if the check is not too deep.

An `async` listener that goes on behind an `await` and compares is a frame as before. When it only called a function that awaits, and did not go on itself, it is no caller any more. For that a record of an origin also has `origin_site`, the number of the place where the page read the `origin` of the event that is compared. It comes out of the taint of the text, so it holds behind each `await`, timer and helper. When the helper takes the event and reads its `origin` itself, it is the place in the helper. In `other_callers` such an entry is `[seq, stack, origin_site]`, and two entries with different places are different. The `source` of an event is a window, which carries no such place. Its first 8 checks at a place after each read of a `source` look for further callers, since hot code can compare windows for other reasons. So when a page reads it once and checks it more than 8 times at one place, new callers behind the 8th check are missing, and are not counted.

These frames are left out: code of the engine itself, as of `Array.prototype.map`, of the browser and of an extension, of the debugger, and of an origin that the reading document may not see. The list ends where a task or a promise job began, so behind an `await` it has only what ran since. For an answer that comes later, as of `cookieStore.get`, the callers are those of the call. Of a worker only the stacks of its records are told, and further ones count as `callers` in `dropped`.

Every tier tells the same callers, also those that it inlined. No code of the page runs for it, not even `Error.prepareStackTrace`, and no function or script is kept. Callers are only looked for where a record is made, where `times` has room, and for `other_callers`. A read from a known place does not walk through the frames for the last of these: the return addresses on the stack are hashed, and only a hash that the name has not had before leads to a walk (`HashOfPageStack` in `js/src/jstaint.cpp`). Two stacks can have the same hash. Then the second one is missing in `other_callers` without being counted, but none that is told is wrong.

## Senders of messages

A handler that compares the `source` of a message event with a window tells who may send to it. Each such comparison with `===`, `!==`, `==`, `!=` or a `case` label has a record. These records come in `sender_checks`, not in `records`, because a reader that does not know them would take their `key` for a constant of the page.

| Field | Meaning |
|---|---|
| `kind`, `source`, `operation` | `compare`, `window`, and `StrictEq`, `StrictNe`, `Eq` or `Ne` |
| `key` | what the page compared the sender with |
| `excerpt` | what the sender was, in the same words |
| `present` | whether both are the same window, also for `!==` and `!=` |
| `key_frame` | when `key` is `frame`: the attributes `name` and `src` of its element, at most 256 characters each. One that came out of a cookie is empty |
| `later_task` | true when the comparison ran in a later task than the last read of this sender's `source`, else absent |
| `needle_type`, `taint_sources` | `window`, and `MessageEvent.source`, which is no taint source |
| `stack` | which listener compared ([Callers](#callers)) |

The words say what a window is to the page that compares. The first one that fits counts, so in a page that nobody frames `parent` and `top` are `self`:

| Word | Window |
|---|---|
| `self`, `parent`, `opener`, `top` | the page itself, its parent, its opener and the topmost page |
| `frame` | a frame of the page |
| `other` | any other window, such as a frame inside of a frame, and an object that is no window |

So a handler with `if (e.source !== parent) return;` in a page that another site opened has a record with `key` `self`, `excerpt` `opener` and `present` false: framing the page would pass the check.

A window is told by the messages whose `source` the page has read, since the object is the same wherever it comes from. So a comparison of two other places counts too: `window !== parent`, with which a page asks whether it is framed, has a record once the page has read the `source` of a message of its parent, and looks like a check of the sender against `self`. Mostly such a question comes in another task, and then the record has `later_task`. So has that of a handler that waits for a timer or an answer before it compares, but not after an `await` that ends in the same task. When both windows sent a message, the sender is the one whose message was read last. A document remembers the last 64 senders and counts those that it forgets as `senders` in `dropped`. A place that compares with many frames records five at once, always records the one that matched, and counts the others in `other_values`. There is no record for a comparison with `null` or `undefined`, for `Object.is`, for a search such as `[parent, opener].includes(e.source)`, for a lookup in a `Map`, a `Set` or a `WeakMap`, when code of another frame compares what the page read, for a source that is a port or a service worker, and in a worker, whose messages have no window as their source.

Until code of a realm reads the `source` of a message, compiled comparisons of two objects only ask a fuse, and those of Ion ask nothing. From then on a comparison with a window, or with an object of another compartment, leaves compiled code, and one of other objects checks that none of the two is a window.

## Whose text it was

A record has the number of the step that its text came out of (`of`, [TaintFlow.md](TaintFlow.md#when-a-step-ran)), so a test belongs to an input also when another one had an equal text:

```js
const user = params.get("user");  // step 12, record 13 with of 12
const mode = params.get("mode");  // step 14, record 15 with of 14
if (mode === "x") {               // record 16 with of 14
  show(user.slice(1));            // step 17
}
```

A text that the page changed is of the last change. The flow of a sink has the steps with their numbers, so one can tell that a tested text went into it. A comparison of two inputs has `other_of` for the other one, and so has one with the origin of a message. A property whose value has no taint, as a number, an object or a name that is not there, has the number of the text or the message that its object came out of. It has none when code put the object together, or wrote a name there that is another input. A name that the page writes on the object of a message, as in `data.ready = true`, counts as one of the message.

A call that gets a text as an argument leaves a step too, but the text stays the same, so it does not count here. When the parts of a text came out of several steps, `of` is the last one. There is no `of` when no step has a number, or when a `read` gives an object that is no message. A read of several values, as `getAll()`, has that of the first one. Two tests with the same `of` need not have had the same text: in a loop a step can stand for later rounds ([TaintFlow.md](TaintFlow.md#when-a-step-ran)).

All that a message brought has the step of the message: its texts, the fields of its objects, and the read of its `data`, also when that is an object or a number. The `origin` that code reads is a text of its own, with a step for each read.

### How a text was made

Pages cut a text, decode it or write it in small letters before they test it, and most of these texts never reach a sink that has their flow. So the events tell the steps of each text that a `compare`, a `lookup`, a `throw` or a `property` record is of, back to its sources:

```js
const host = new URL(params.get("next")).hostname;   // steps 11 to 13
if (host.toLowerCase() === "good.test") {}           // step 14, record with of 14
```
```text
steps: [[14, {operation: "toLowerCase", arguments: [], place: 20, after: [13]}],
        [13, {operation: "URL", …, after: [12]}],
        [12, {operation: "URLSearchParams.get", arguments: ["next"], …, after: [11]}],
        [11, {operation: "location.search", …, after: []}]]
```

**An expression of the code is one step of a text, however often it ran.** So a text never has more steps than the code that made it:

```js
text.split("+").join(" ")                              // two: Array.join and split
text.split("+").map(part => part.trim()).join("")      // three
for (const sign of signs) text = text.replace(sign, "") // one
```

When the browser joined a text without a step, as `textContent` of two nodes, `of` names the last step of the newest part, and `beside` lists those of the others, with null for a part whose steps nobody here knows, as one that came with a message of a worker. The second one of two inputs has them in `other_beside`.

Each text has steps of its own: when code calls `text.toLowerCase()` for one input and then for another one, a test of the first text leads to the first input alone.

| Field | What it says |
|---|---|
| `operation` | that of the step in a flow ([TaintFlow.md](TaintFlow.md)) |
| `place` | a number of `places` |
| `after` | the numbers of the steps before, one for each input when a text came out of several. It says what the operation worked on, so a part of a text has all inputs of the whole one there, also those that the part has no character of. It never leads in a circle: when two inputs of a text came through the same expressions in another order, one of these steps leaves the other out and has a `gap` |
| `runs` | `[first, last]`, the numbers of the oldest and the newest run, when the step stands for several, or when another step has the number of its only one. Its own number then only names it. Of the step that `of` names, the last run made the text, or a round of the same loop that the flow left out, so a flow of a sink that has a step with this number has the text in it. The number of a step without `runs` is that of its only run |
| `arguments` | the names by which `URLSearchParams.get()`, `getAll()` and `JSON.parse` read, each once, the oldest read first, up to 32. A name that has the text of a cookie is left out, and so are all paths in a parsed text with one. All other steps have none, since their arguments can be the texts of other operands |
| `from` | where the text stood that it worked on, when that is known ([Where a text stood](#where-a-text-stood)) |
| `gap` | true when steps before it are left out, and not there otherwise |
| `repeats` | true when it stands for all further rounds of a loop too ([TaintFlow.md](TaintFlow.md#what-a-flow-leaves-out)), and not there otherwise |

A read of the page's own address is one step, though the origin in it has a source of its own (`location.origin`). A text of the origin alone has that one.

What a text was split by, or what was replaced in it, is the `key` of the `compare` record of that call: it has the place of the step as its `site`, and the next lower number, as a record or as an entry in `times`. A step with `runs` has one for each run. An `indexOf` before a `slice` has such a record too, at its own place. An attribute of an element that code found by an input has the steps of the lookup in `after` beside its own.

A step is told once for a document, like a stack, and as a whole. When two texts show it with different steps before it, as a join of two inputs of which code also tested a part, it has a number for each of them, so the way of each text is its own. After very many others a step can be told again. A source is a step too. Its `place` is that of the read, so a read that came again leads to the record of the first one.

A step that has no number, as of a message between a page and its worker, is not told, nor what was before it, and the step behind it has a `gap`. A document has room for 32,768 steps and 256 more each second, with at most 4 MiB between two events. Of one text 512 nodes of its flows are looked at, those of the last change first, and of all texts of a document together 65,536 more and 4,096 for each second. A text has at most 512 steps. When it needs more of either, some of its steps can be missing. Then the step in front of them has a `gap`, and the text counts as `steps` in `dropped`.

### Where a text stood

`from` is `[number, start, end]`: the tested text stood from `start` to before `end` in the text that came out of the step `number`, of its last run, when only cuts and joins lie between. So one can say which parameter a page tested:

```js
// The address ends with ?a=1&tab=dark, and its read is step 11.
const pair = location.search.slice(1).split("&")[1];
const value = pair.split("=")[1];
if (value === "light") {}                      // from: [11, 9, 13], and "tab=" stands before it
if (decodeURIComponent(value) === "light") {}  // no from, but the step of the decoder has [11, 9, 13]
```

These steps lie between, in any order and number:

| Step | `from` goes on |
|---|---|
| `slice`, `substring`, `substr`, `charAt`, `at`, `trim`, `trimStart`, `trimEnd`, a `split` by a text, `match` without the flag `g`, `matchAll`, `RegExp.prototype.exec`, and what the function of a `replace` or `replaceAll` gets of a RegExp | in the text that was cut |
| `concat`, also by `+` and in a template | in the one of the two texts that has all of it |
| `replace` and `replaceAll` with an equal text as their result, as when nothing was found, and `toLowerCase`, `toUpperCase`, `toWellFormed`, `RegExp.escape` and the global functions that encode and decode, as `decodeURIComponent` and `escape`, `padStart`, `padEnd` and `repeat`, when they had nothing to change, and a `split` without a separator | in the same text |

A record has it for its text, with `other_from` for the other one of two inputs. A step has it for the text that it worked on when it ran once, made one text out of one, and changed something. These are the ones in the last row, `normalize`, the methods for a language as `toLocaleLowerCase`, `padStart`, `padEnd`, `repeat`, the methods for markup as `link`, `atob`, `btoa`, `JSON.stringify` of a text, `URL` and `URL.parse`, `CSS.escape`, and the methods of `Uint8Array` for base64 and hex. `TextDecoder.decode`, `toBase64` and `toHex` have it when the bytes are ASCII and all of one input. A step that puts another input into its text, as `replace` or `padStart` can, has none, since a part of what it gave can be of either.

It is not there when

- nothing was cut, or the text has parts of both texts of a join, or an `Array.join` lies between, which gives `from` its number instead
- a `split` by a RegExp, a `match` with the flag `g` or a RegExp whose `exec` is the page's own lies between, since their arrays do not say it
- a flow left rounds of a loop out, or the step `number` is in such a round
- the page took a part of a text in a way that leaves no step: a character by its index or by a loop over the text, `RegExp.$1`, a direct call of `Symbol.split`, or a part of a node. The lengths of the texts tell this. A step that does not say how long its text is, as one that the browser ran for the page can be, gives no place either.

A text of one character without `from` can be a part of the text of its step.

### The sender of a value

A `property`, `compare`, `lookup` or `throw` record whose input came with a message has `message_origins`, a list of the origins of those who sent it, as `MessageEvent` gives them, also `null` of a sandboxed frame. When a text was sent on, only who sent it to this page is told, but for a flow that was cut down to its sources since memory was short, which keeps the first one. A text out of several messages, and a comparison of two messages, tell up to four origins. The sender counts as a part of the value ([Values](#values)), so the same text of another sender has a record of its own, and all that `counts` and `times` tell of a record is of its senders. Data of a `WebSocket`, a `MessagePort` or a worker have no origin, and neither has a message while `tainting.source.MessageEvent` is off. A field without a text, as `{open: true}`, has the origin only when it has an `of`, and none when its sender only sent on an object that another message had brought.

## Values

A read, a lookup, an enumeration, a comparison or an error at one place has a record for each different value: a second message, a new fragment or a changed storage item that the same code reads is a new record with an `excerpt` and a count of its own. Values are told apart by a hash of the whole text, so two records of a place can show the same excerpt. Of a text of more than 4096 characters the hash takes the first and the last 2048 and the length. Values that are no text are told apart by their type tag, and those of an enumeration by the names. The same data of a message from another `origin` is another value, also where code tests or reads a text or a field out of it, so what a second sender causes is told when a first one has sent the same a thousand times. (In one case of 255 two origins count as one there.) So is the same text from other sources in a comparison. A text that no record shows, that of a cookie in a `property`, `compare`, `lookup` or `throw` record, is not told apart.

A place, which is one key read by one operation at one site, records up to five new values at once and gets room for one more each second. There is as much room again for the same value from further senders, of the place and of the document, so that these push nothing new out. A document records 4096 values beside the first one of each place, with at most 1 MiB between two events and none while its other records hold more than 2 MiB. They take nothing from the budgets below. Reads of the values left out count in `other_values`. In a comparison the first value of each input that the site tells apart has its record without this room.

`counts` tells how often a value came, and `times` when. A place tells eight repeats of its values and gets room for one more each second, a document 8192 and 64 more each second. The time counts once for each event. Of a comparison of two inputs `times` tells the step of the first one, and not that of the other. So `times` tells the first rounds of a loop and not the later ones, and `counts` has all.

## Cookies

The reads of `document.cookie` and `cookieStore` show the text of a cookie. The other records hide what the page made of one:

- The `excerpt` of a text that carries a cookie source is null, also when the page got the text back from the storage, a message, `history.state` or a `URLSearchParams`, and for a text that is only partly of a cookie, or that a getter or a prototype of the object gives.
- An object that got a cookie as a name or a value keeps that source when the value is overwritten, and so do its copies, its clones and what `JSON.parse` makes of its text. A number or a boolean that `JSON.parse` made of a cookie carries no taint, so its object remembers that it has one. `JSON.stringify` then writes all numbers and booleans of that object, its copies and its clones, also in lists, with the taint of the cookie. Those of an object that code only gave a cookie are of the page, or a number that the page made of the cookie. No sink is told of them, but for the records they are of the cookie too, and `JSON.parse` sees them, so the object that it makes hides them.
- A read whose key came out of a cookie makes no record, as `seen[session]` or `params.get(session)`. While a getter or a trap runs for such a key, the page's own code makes no `property` record either.
- An enumeration leaves such a name out and sets `names_cut`, and an object with such a name makes no `lookup` record.

A page that puts a cookie into an address is still an exception, in two ways:

- The taint of an address does not leave the process of the page. The parent process reads the values of a request without it, so a `reflection` record shows a cookie that an answer writes back, in `canary` and `input_url`, and the records of the other values of that address show it in `input_url`. A page that was opened with such an address shows it in the records of its `location`.
- The fields that hold a whole address, `site.filename`, `input_url` and `worker_url`, are not checked.

This holds as far as the taint does. A number that page code makes of a cookie, as `Number(text)`, or takes out of its object or list is a number as any other. The names of an object that gets no mark carry none either, as a function or one behind the 4096 marks of a zone. The names and values of `localStorage` keep their taint only in the process of the page that stored them, and only for the last 1,000 items with an input. When that process has ended, they are read without taint. So the records of a later visit show a cookie that the page stored there, as a name or as a value.

Addresses and names of code are shown as they are. A cookie that the page puts into an address can stand in `document.URL`, `documentURI`, `baseURI` and the `url` of a navigation entry after `history.replaceState`, in `page_url`, `frame_url`, `input_url`, the `filename` of a site, and the `canary` of a `reflection` record. One that names a function or a class can stand in `function`, also in that of `places`, and in `table`.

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

Records are deduplicated on kind, source, operation, key, call site and value ([Values](#values)), with a repeat count. The first record of each distinct (kind, source, key) is kept until a document holds 4096 of them per kind. `property` and `compare` records also distinguish present from absent, including in this distinct-key budget, `property` records their `input_names`, and `compare` records their RegExp flags, their `needle_type`, the other input that they were compared with and whether their input is a cookie input. A known key at another site or operation has a budget of 4096 records, and `compare` records have 4096 of their own. Some records take nothing from any of these, because one busy place can make very many. A document has 4096 records of each of these kinds, with at most 1 MiB between two events: `lookup` records, whose others count as `lookup_budget`, those of [two inputs](#two-inputs), whose others count as `compared_inputs_budget`, and comparisons with needles beyond the 32 or 96 of a site, whose others count as `compare_site_cap`, and in `other_keys` when their input has a record at the site. A `mark` ID gets up to 256 non-distinct property records, shared across copies that inherit that ID, before excess records count as `object_repeat`; this limit does not apply with the test-only `tier_in_key` pref. A zone marks 4096 objects that only hold an input as a value, or whose keys come out of a cookie or the storage alone, such as the rows of a cache. Behind these there is room for 4096 objects with another key that an attacker can have chosen, by the rule in [Sources](#sources), and for objects with a `server.reflection` value. An object that the page has dropped gives its room back at the next garbage collection, but one that outlived a small collection only at a full one. Of the objects in one message the first 1024 get a mark. Excess marking attempts count as `zone_mark_cap`. A keyless source keeps the first record of up to 256 sites. Enumerations have 1024 records. A document holds at most 4 MiB. Under pressure excerpts go first, then repeats, then keyless sites, and a distinct key last.

## Taint reports while input reports are on

`__taintreport` then carries `doc` and `seq` from the same counter, and goes to the own window and the parent by the rule above. A flow in a dedicated worker has the `seq` of when it was made there. That of a shared worker, which can run in another process, has one of when it came to the window. With input reports off it keeps its old targets. In either case a report that cannot be delivered never throws into the page. In either case the report and its parent copy are objects with a null prototype whose fields are defined, not assigned, so setters or values a page puts on `Object.prototype` can neither change nor drop a field. The event is made and sent in C++ (`dom/tainting/TaintReport.cpp`), so it calls nothing that the page put in place of `Date.now`, `dispatchEvent` or another method or getter. A flow that a listener makes while it handles a taint or input report is reported too. Within two reports no further one is sent, since a listener that writes into a sink for each report would go on without an end. Such a flow is told on the console, with the words "It sent no report". While `tainting.active` is set, `document.open()` keeps the window's listeners of `__taintreport` and `__inputreport`.

## Workers

A dedicated worker, nested or not, sends its records to its owner window on the main thread from its microtask checkpoint, which delivers them with the window's next event. The relay goes by the owner window's id, so it also arrives after the owner terminates the worker. A record keeps the number of when the worker made it, so it can be smaller than those of an event before. The counts stay in the worker, so `counts`, `times`, `other_values` and `other_callers` tell nothing of its later reads. Shared and service workers have no owner window: their records are dropped, and the first drop of each worker logs one console warning with its count.
