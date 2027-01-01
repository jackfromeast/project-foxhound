# TaintFlow

Foxhound will trace the flow of tainted strings throughout the engine inside a "TaintFlow" datastructure (available from JavaScript as the "flow" property). 
The flow is made up of several nodes, one for each operation that was performed on the tainted data. The taint flow tracing is currently considered a "best-effort" service.

Mainly two types of operations are currently recorded in the taint flow: function calls and JavaScript string operations.


## Function calls

These are added to any tainted string arguments during a function call. Their purpose is to help identify the vulnerable code in the application.
The engine will generally fail to record function call information when executing in one of the JIT modes (instead of the interpreter). As such, functions
that are used often by the application will likely not show up in the trace.


## String operations

**A step is what code of the page did with the text.** What the engine does by itself on the way is none (`StepOfRegExpMatch` and `IsJoinOfStringMethod` in `InputCompare.cpp`):

1. `match`, `matchAll`, `replace`, `replaceAll` and `split` run a regular expression and leave their own step alone, and no `RegExp.prototype.exec`. That goes for the named groups of a match too, and for a pattern of another compartment or behind a proxy, as long as its methods are those of the engine.
2. What a function in `replace` or `replaceAll` gets has the step of that method, with the pattern, the text and the number of the group. The page called it to cut this text out, and the function may use it for something else than its result. What the function gives back goes into the result, so a text that it hands on has the step twice.
3. `replace`, `replaceAll`, `padStart`, `padEnd`, `repeat`, the methods for HTML such as `link` and `bold`, and `toLocaleString` of an array join their result, and none of these joins is a `concat`. So neighbours in the result with the same flow are one range, such as both copies of `text.repeat(2)`.
4. What has no other step keeps the one of the engine: a call of `exec`, a direct call of `Symbol.replace`, `Symbol.match` or `Symbol.split`, and the joins of `String.raw`. A direct call of `Symbol.replace` whose result has more than 64 ranges leaves some of its joins out.
5. A call of a method that makes a text is a step, whether the text changed or not: `replace` and `split` that find nothing, `trim` and `toLowerCase` with nothing to do, `slice(0)`, `toWellFormed()`, and the `join` of an array with one text, also by `toString()` or `String([text])`. The result is a copy, so the text that the page had is left alone. A join with an empty text (`'' + text`, `` `${text}` ``, `text.concat('')`) and a conversion (`String(text)`, `text.toString()`, `text.valueOf()`) are none, since they give the text as it stands.
6. `JSON.parse` stands in what `response.json()` and `XMLHttpRequest` with `responseType = "json"` give, though the page did not call it. Its argument is the place of the value in the answer, such as `$.items[0].name`, which nothing else tells.
7. A read that gives the text of a node leaves no step: `textContent`, `nodeValue`, `data`, `innerText` and `outerText`, and `toString()` of a range and of a selection, which give it for a part of the document. One that writes a node as markup leaves one step with its own name: `element.innerHTML`, `element.outerHTML`, `element.getHTML` and `XMLSerializer.serializeToString`, or the source `script.innerHTML`. So does `CharacterData.substringData`, which cuts a text. That the browser puts the markup together and escapes characters for it is none (`StringBuilder` in `nsContentUtils.cpp`), so it is not told when a sink of an insertion reports the HTML of what was inserted.

Known gaps. The items of `a.union(b)` have the step `Set.values` twice when they come from `b`, since the engine calls its `keys()`. The names that one input wrote in one object share the steps of the first (`InputReports.md`, "Names of an object").

These are added during processing of JSString objects in native C++ code. They should be available for most (ideally all) of the String.prototype methods.
A step has the place of its operation in the page's code. In optimized code the frame shows the last place at which that code can be left, so an operation that is no call there names its own place: `newPlace()` in `WarpCacheIRTranspiler.cpp` and `AutoTaintSite` in `VMFunctions.cpp`, for joins and for `toLowerCase` and `toUpperCase`. The optimizing compiler may join two operations into one, or move one out of a function that it inlined. Two joins or changes of case at different places stay two.

A link keeps its parsed address with the step `element.attribute`. A part of it, such as `link.search`, that holds an input of an attacker tells the place of each read. For a part without such an input the step has the place of the code that had the address parsed, such as an earlier read, or none.

The string methods that are written in script, such as `slice` and `replace`, note their step with `AddTaintOperation`. It gives a text without taint back as it is, and for one with taint a copy that has the step. So the page's own text never gets a step of a method, also when it is the whole result, and two calls may share a string. A sink adds its step to a copy too, which the report shows and which `eval` and `Function` compile. So a text that is used twice, or that optimized code makes once for all rounds of a loop, has one step of a sink in each report and none in the page's text.

A replacement text can have signs, such as `$&` for the match or `$'` for the text behind it. The characters that a sign copies keep their taint. Those without taint get the taint of the sign: they are the page's characters, but whoever wrote the sign decided that they stand there. So an input of signs alone leaves taint too. A sign without taint gives none.

The parent process keeps the items of `localStorage`, as plain texts. So each content process remembers the last items with an input of an attacker, in the value or in the name, that its pages stored (`dom/localstorage/LSStoredInputs.h`). A read that gives an equal text has the taint of that value, and one that gives another text or none ends it. A name keeps the taint of an input that wrote it, also when the page writes the item later, until the item is removed. `key()` gives it back, and while the input records are on so do `Object.keys`, `Object.getOwnPropertyNames`, `Reflect.ownKeys`, `Object.entries`, `for...in`, `JSON.stringify` and copies of a whole store, as for `sessionStorage`. `JSON.stringify` with a list of names gives none. When the page has made an item and an input writes the name later, it is marked in `localStorage`, where an item of an earlier visit looks the same, and not in `sessionStorage`. A store with more than 256 names of inputs marks each name in a list, as [any other object](./InputReports.md#names-of-an-object) does, but not in `key()`. A page of another process sees only `localStorage.getItem`, and so does everybody for a value that has the taint of a server's answer alone, some seconds after the write. There are at most 1,000 items of 32 MB together, in which each step of a flow counts 512 bytes. When there is no room, the oldest items give up the steps of their flows first, all but the first one of each source and the newest step, which has `gap: true`. Then they give up their values, and their names last. An item that is too large by itself makes room alone. `dropped.stored_inputs` of an [input report](./InputReports.md) counts each value and each item that lost its inputs, not the steps. The end of the last private window takes the items of private windows.

An attribute that is written with an equal text takes over the inputs of the new text, and so do the kept address of a link, the base of the document, the value of a field and an item of `localStorage` or `sessionStorage`. The page sees no more of it than of any equal text: nothing loads, and no event, record or call comes on top. A relative link whose address was parsed before keeps the inputs of the old base, and the kept address of an SVG link with `xlink:href` those of the old text.

A literal of code with taint is a string of the script with the taint of its place in the code. When the code is optimized, the literals become atoms, which hold no taint. Only a literal with a value of an attacker (`ScriptSource::holdsInput`), such as a reflected parameter, stays as it is and keeps its taint for good. For the compiler each constant is a text without taint, so this literal is no constant there (`MTaintedLiteral`). The literals of code that came by `fetch` or `XMLHttpRequest` have taint only until the code is optimized. Each join with them is a call that notes a step, and a page can fetch all of its code.

Numbers hold no taint. So the compiler must not make a character of a text out of its number: `charAt`, `s[i]` and `at` test the text for taint first, and a slice of one character stays a slice. `String.fromCharCode(s.charCodeAt(0))` has no taint in any code.

In theory, they should still be available during JIT execution, however, a few methods are actually "inlined" by the JIT compiler and will thus not be recorded.

## Operands

A step keeps at most 128 characters of each operand that is a string, in `arguments`. `arguments_cut` has the indexes of the operands that are longer, and a step without such an operand has no `arguments_cut`. A build with `--enable-taint-full-args` cuts none.

```js
let step = (String.tainted("a".repeat(200)) + "x").taint[0].flow[0];
step.arguments;      // ["aaa…", "x", "tainted:L"], the first one with 128 characters
step.arguments_cut;  // [0]
```


## When a step ran

Each step has a number, `seq`. One counter of the process gives it to all steps and to the records and reports of all documents ([InputReports.md](InputReports.md)), so one can tell whether a page tested a text before or behind a change of it:

```js
const name = params.get("name");            // step 12, record of the read 13
if (/^cdn-/.test(name)) {                   // record of the test 14
  script.src = "https://" + name + "/x.js"; // steps 15 and 16, sink 17, report 18
}
```

A larger number ran later, also in another thread when it was told of the first, as a worker by a message. The numbers have gaps. Both sides of a join of two texts with taint have the same one, and each text that a `split` or a match gives has one of its own. The steps of one flow mostly rise from the source on, but not always: a text out of an element has the lookup that found the element behind its own steps, though that can have run before.

Compiled code can move a read of the document, such as `innerHTML` or `getAttribute()`, in front of a comparison that stands before it, or take two such reads for one. What the page does with the text comes behind both all the same. All other steps keep their order while comparisons are recorded. Without that it also moves a join or a change of case out of a loop.

A step has no `seq` when nobody here knows when it ran: when it came with a structured clone, a message or a record of IndexedDB, or when it only names the source of an object whose flow was lost. The source `MessageEvent` is a step of the page that reads the message and has one. Neither has a step that code wrote to `text.taint`, nor one behind the first 4,294,967,295 numbers of a process.

A step can stand for later rounds of a loop too: one with `repeats`, one with `gap` and those before it ([below](#what-a-flow-leaves-out)). Then its number is that of a round that was kept, so it says when the step ran at the earliest. The newest step of a text that a loop changed can be such a one.

## Lookups of elements

**Only the inputs that an attacker controls are followed through a list of classes** (`classList` and the other lists of an attribute). The text of each answer of a server has marks, and so have the classes of nearly every element that a page builds from it. The attribute itself keeps all its marks until its list is changed.

An element keeps the flow of one lookup that found it: `getElementById`, `querySelector`, `querySelectorAll`, `getElementsByTagName`, `getElementsByTagNameNS`, `getElementsByClassName`, `closest`, `elementFromPoint` or `elementsFromPoint`. It stands under the flow of each attribute that is read from the element. The first lookup by an attacker's input counts, or else the first one at all. Names of tags and classes become atoms, so a list by them marks the elements that it has when it is asked for with an input. An element that comes into it later shows no input.

The style system keeps a style without marks. What a page reads from the `style` of an element, by property, by `cssText` or as the attribute, has the marks of what it wrote. Which declaration gave a property its value, and which words of a shorthand gave a part of it its value, is asked of the parser, so what a shorthand fills in has no mark. When a word is written in another way, a marked part of it keeps its mark where it stands as often as before, and a word that was marked as a whole stays so. Otherwise the mark is lost, as in a value that is calculated, in the radii of an ellipse in `border-radius`, and in a shorthand of more than 32 words in all its layers. A word that stands for an input and for the same text of the page, such as the one of `margin: 1px`, has the mark. A mark can also stand on the word that the style system writes in place of a shorter form, as on `all` when only the `0s` of `transition: 0s` is an input. A page that sets the text that is there already changes nothing, so the mark stays as it is. There are no marks in computed styles, in the rules of a style sheet and in what `attributeStyleMap` gives.

**Only the inputs that an attacker controls are followed through a style** (`AttackerTaintOf`). The text of each answer of a server has marks, and so has the style of nearly every element that a page builds from it, so to follow all would slow down each write and read of them. The attribute as the page or the parser wrote it keeps all its marks until a property is written.

Inputs have two ranks. What an attacker sends directly, such as `location.hash` or a message, counts more than a text out of the storage, which the page wrote itself. So a lookup by `location.hash` takes the place of one by a stored text, and one by a stored text that of the page's own. A lookup of the same rank or a lower one changes nothing. A lookup by a cookie alone counts as one of the page's own and shows no cookie. Input records leave out what a cookie names, so without this a record whose key is an attribute of the element would be missing.

The parser of XML gives the texts, values of attributes, comments, CDATA sections and instructions the marks that they have in the source, for `DOMParser`, `innerHTML` in a document of XHTML, and an answer whose stream has marks, as the one of HTML does. A reference such as `&lt;` gives its marks to what it stands for. So does one to an entity of the document. A mark in the declaration of an entity or of a value for all elements is lost, and so are those in names and in the document type. When the source has one flow from end to end, as an answer of a request has, everything has that flow, also what the document type gives.

The parser of HTML holds some characters back until it knows what they are: a line end, a `<` that begins no tag, and `]` in a CDATA section. They keep their marks. Where it holds two back, such as `</` in a text area, both have the mark of the first.

The document that an `XMLHttpRequest` makes of its answer, of HTML or of XML, has the source `XMLHttpRequest.response` with the same arguments as `responseText`. So every text and value in it is marked from end to end. The source has no place in the code, since no code of the page runs when the answer comes.

Firefox also parses each answer of XML whose request has no `responseType` of its own, so that a page can read `responseXML`. **Such an answer costs its marks even when the page reads only `responseText`**: 83 in place of 30 ms for 1 MB, 270 in place of 94 ms for 3 MB. It is a known limit. Without marks there, the flows out of `responseXML` would be lost. A request with `responseType = "text"` pays nothing.

## Marks lie in their text

A text of a page or of a document takes only ranges that are places in it: each has characters, begins behind the one before and ends within the text. `JSString::setTaint()` and `nsTSubstring::AssignTaint()` cut off everything else. A range that does not fit comes from an operation that changed a text and not its ranges, so its other marks are on wrong characters as well. A build with assertions stops there, and the stack names the operation. A page can write any range to `text.taint`, so the setter cuts them before, and nothing stops there. Tests make a text with other ranges by the testing function `setTaintRanges()`, which no page has.

## The text of the document

`tainting.source.element.text`, which is off by default, makes a source of the text that a page takes out of its own document. Code of a page that runs such a text, a script gadget, can then be found also when the text is one of the server. The source is `element.text`, for these reads:

- `textContent`, `innerText`, `outerText`, `nodeValue`, `data`, `wholeText`, `substringData()`, and `toString()` of a range or a selection
- `innerHTML`, `outerHTML`, `getHTML()` and `serializeToString()`
- `text`, `document.title`, `defaultValue` of a `<textarea>`, `value` and `defaultValue` of an `<output>`, and `value` and `label` of an `<option>` without that attribute, also as `value` of its `<select>` or in a `FormData`

Its arguments are the element, as `element.attribute` describes it, the name of the read, and who wrote the text:

| Third argument | Meaning |
|---|---|
| `server` | All of it is as the parser of the document got it over HTTP, also from a service worker of the site. Copies and parts of it stay so |
| `page` | A script, `innerHTML`, `document.write()`, a `DOMParser` or a user who types into the page wrote it, or the document is one of `srcdoc`, `blob:` or `data:`, one that `XMLHttpRequest` got or the result of an XSLT |
| `mixed` | Both |
| None | There is no text in it, or the read does not know: `toString()` of a selection, `getHTML()` with shadow roots, a processing instruction, and `defaultValue` of an `<output>` behind a new `value` |

This counts texts, and in markup also comments. Tags and attributes do not count. `innerText` counts the hidden texts that it leaves out too. A text without characters does not count. A text that the server and the page both wrote into is one of the page. The browser notes this while it parses, so a document that was loaded before the preference is set has `page` everywhere.

Only characters without a mark get the source, and the others get no step from it. As with an attribute, the lookup that found the element comes first. The text of a `<script>` that is read by itself has no source when it ran or can still run. It has one when the browser never runs it: that of a template, of JSON or of an import map, of a script with `src`, with `nomodule` or for another event, of one that `innerHTML` made, of one of a `DOMParser` or an `XMLHttpRequest` as long as it stands in their document, of a copy of a script that has started, and of one without its end. What stops a script only when it starts, such as a policy of the page, does not count. All of the markup around a script has the source too, and its code counts for the third argument. It is no input of an attacker, so a comparison with it gives no record. The document itself never has it.

Three reads are not told: `stringValue` of an XPath result, `oldValue` of a mutation record, and the rules of a style sheet.

## What a flow leaves out

What the browser fetches for itself is no read of the page and gets no source. `window.name` of a frame has the source `window.name`, although the browser took the name from an attribute, and `input.value`, `textarea.value` and `select.value` have only their own, the last one for an option with the attribute `value`. A mark that the text has already stays. `element.attribute` is the source of what the page reads from an attribute, by `getAttribute()` or a property such as `title`.

Every operation on a text adds a node to the flow of each of its ranges, and the nodes of all earlier rounds stay alive. A loop that builds a text, such as `s += c`, would so keep the square of its rounds: 8 million nodes for a text of 4,000 pieces.

So a flow keeps four rounds of a step that only moves text. The fourth node has `repeats: true`, which says that the step ran four times or more. Further rounds add no node, and their operands are not kept. The operations that only move text are `concat`, `slice`, `split`, `substr`, `substring`, `Array.join` and the `function` nodes of calls.

Two nodes are the same step when all of this holds:

1. They have the same operation at the same place in the code. For a call this is the place of the caller. So one call of `concat()` with more than four texts counts as a loop.
2. A `function` node has the same function, and the same number of the argument. So different functions that are called from one place all stay.
3. An `Array.join` or a `split` has the same separator. The two together replace characters, so an escaper that is made of them keeps each of its replacements.
4. Only moves lie between them. When the text went through any other step since, such as a decoder, the same code leaves its nodes again, so the order of the steps stays true.
5. The first and the fourth are at most 72 nodes apart. So a loop with more than 24 such steps in a round is not found.

Every other operation has a node for each time that it ran, also in a loop: sources, sinks, encoders and decoders, `replace`, `trim`, `toLowerCase`, `match` and all others that change the characters or test them. By rule 4 the moves around it stay as well.

**A loop with such a step** is bounded by a cut. That is a page that reads `localStorage`, an attribute, `innerHTML` or its own address, changes the text and writes it back, and also code alone, such as `s = s.trim() + part` or a copy by `JSON.parse(JSON.stringify(state))`. A flow of more than 48 steps is looked at before a step that is no move.

**When its newest rounds are the same**, with the operands that count, the flow goes back over them, and the step that the text takes now says `gap: true`. From then on the flow knows its round. When the same step comes again and all steps since then are those of the round before, the text gets the flow that it had then, so a round leaves nothing. The flow always ends with the step that the text took last, and nothing that a round did for the first time is lost. A round has at most 24 steps. The path of a `JSON.parse` does not count, so it can be that of an earlier round, such as `$.list[3]` for a text that stands at `$.list[2]` now.

**When each round has other operands**, such as another pattern of a `replace`, these steps stay:

1. The first 8, with the source.
2. The newest 16.
3. A read that brings a further input of an attacker.
4. Each step whose operation does not come again at the same place in the code within the next 1,024 steps. For the read of a store, a move and a call the key, the separator and the function have to be the same too. So nothing that the page did is lost wholly, only how often it ran and with which other operands.

The flow of the names of an object, which stands behind that of its text, is cut with it.

The node behind steps that are left out has `gap: true`. Neither way takes less than two fifths of the steps, since such a flow is no loop, or one whose older loops only the second way finds. It is looked at again when it has 25 steps more, or half as many again when it is longer than 50. So a loop does not pay for it in each round, and nor does a text that is used often.

| | The four rounds | The equal rounds, and the cut |
|---|---|---|
| Steps | Those that only move text | All |
| When | At every such step | At a step that is no move |
| It says so by | `repeats: true` | `gap: true` |

So a loop has at most two and a half times as many steps as stay. **A loop that only moves text has no bound when its operands are others in each round**, such as a template that splits by each of its names: rule 3 above keeps all of them.

A node never changes once it is made, so a text that took a flow before the loop went on keeps it as it was.

Ranges with the same flow share it after a step of the whole text too, such as the names of an object in a text of JSON, and `flow` in `taint` is the same list for them. The nodes that one operation adds to the ranges of a text share one copy of the operation. A join of two texts with taint has two, which name the side of the range (`tainted:LR:L` and `tainted:LR:R`), and a third one for a range across both. A literal in evaluated code has one node of its own and shares all others with its code. A structured clone and a message do not share: each of their nodes has a copy of its own.

A structured clone, a message and a record of IndexedDB have room for 256 MB of flows, in which each node counts at least 256 bytes. The first half is for whole flows. Of a later one the clone keeps the first step of each source and the newest step, which has `gap: true`. When all is used, the texts behind lose their taint.

A build without `repeats` or `gap` cannot read a text with such a node from IndexedDB. It refuses the whole record as `bad serialized structured data (taint)`.

## Bytes

The bytes of an `ArrayBuffer` have taint like the characters of a text: ranges, each with its flow. All views of the buffer show it. The interface is `js/public/friend/BufferTaint.h`.

| | |
|---|---|
| Give taint to bytes | `TextEncoder`, `TextEncoderStream`, `MessageEvent.data` and the messages of a `WebSocket`, and an answer that writes an input back: `arrayBuffer()`, `bytes()` and `body` of `fetch()`, and `XMLHttpRequest` with `arraybuffer` |
| Carry it along | `slice`, `set`, `copyWithin`, an array made of another one, `transfer`, `resize`, a structured clone, a message and what it transfers, and the growth of the memory of WebAssembly |
| Take it over into a text | `TextDecoder`, `TextDecoderStream`, all that reads a `Blob`, and `toHex` and `toBase64` of a `Uint8Array` |
| Take it over from a text | `Uint8Array.fromHex` and `fromBase64`, `setFromHex` and `setFromBase64` |

**A store is not noticed**, neither in the interpreter nor in compiled code, so no store is slower. The zone keeps a copy of the tainted bytes beside the buffer, and who asks for the taint compares them. A byte that is another one by now has none. When a range was written over in part, a rest of fewer than four bytes has none either, since those can be equal by chance. **So a longer part that is equal keeps its taint**, as when a loop of the page writes an address of its own over one of an input and both begin alike.

**Bytes that code of the page writes** come from numbers, and a number has no taint, as in `Uint8Array.from(atob(text), c => c.charCodeAt(0))`. So each thread remembers the last 32 tainted texts and answers that became bytes, at most 1 MB each and 4 MB in all. `TextDecoder` looks for its bytes in them, at least four, when the browser does not know who wrote these. It knows it of what an encoder gave and of an answer that was searched for inputs, but not of a copy of these, up to 1 MB and while the thread remembers anything, for as long as the bytes have the same hash. After 65,536 such buffers without taint it forgets them, and begins again. **Equal bytes that the page wrote itself get the taint of the input too.** The browser does not say so either of bytes that it makes of a text without taint, by `fromBase64`, `fromHex`, the two that write into an array, `encodeInto`, a body or a `Blob`, and they are looked for too. Such a text has often lost its taint in code of the page, as in `btoa(String.fromCharCode(...bytes))`, and the equal bytes are all that is left of the input (`test_flows_by_equal_bytes.html`). The price is a known gap: a text of the page itself with equal bytes gets the taint of the input. The memory lasts as long as the thread. So equal bytes are found across the pages of a tab too, also on a page of another site while both sites share a process, and the flow does not say that equal bytes were the reason. `encode` is the exception. It knows its bytes, so there a text that lost its taint stays without.

**A `Blob` has the taint of its parts by bytes** (`BlobImpl::Taint()`). That of a text part stands with its string, and an array is asked for its own when the `Blob` is made. `text()`, `bytes()`, `arrayBuffer()`, `FileReader`, `FileReaderSync` and a slice take it over. `stream()` gives each piece its part. The `Blob` that `blob()` makes of an answer has what the other readers of the answer give, and so has that of an `XMLHttpRequest`. An answer that writes an input back is searched for it when it has less than 1 MB, since a longer one lies in a file. The parent process sends the `Blob` of a `blob:` address without its taint. So the process that made the address gives it back, by `fetch()` and `XMLHttpRequest`, in a window and in a worker. Known gaps: a `Blob` out of IndexedDB, one that another process made, one that goes to a shared worker or comes back from it, and in a worker a part of one by a `Range` header.

**So has the body of a request or an answer that the page makes**, of a text, an array, a `Blob` or `URLSearchParams`, also after `clone()`. `text()` and `json()` lay `fetch.text()` or `fetch.json()` over it, as over an answer of a server, since the page can have made the body of one that lost its taint. The Cache API keeps no taint. So the thread remembers the bytes of what the page puts there, as it does for bytes that code of the page writes, and an answer that the page made looks for its own among them. An answer of a `blob:` address has no taint when it comes back out of the cache, since the page did not make it with `Response`. `Response.json()` keeps the taint of its value and adds its step. A stream of the page as a body loses it, and so does `formData()`. So does a body that goes to a service worker, and one that a service worker answers with.

**WebAssembly copies the bytes in its memory unseen.** So `encodeInto` remembers the bytes of a tainted text as `encode` does, and a copy is found by them. The code that Rust puts around a module (`wasm-bindgen`) writes the ASCII at the start of a text as numbers, by `charCodeAt`, and gives only the rest to `encodeInto`. A text that begins with ASCII is a known gap there, and so is one that the module changes. As everywhere with equal bytes, a word of the module itself, such as `name` or `null`, gets the taint of a remembered text that holds it.

**All bytes of a message are an input**, up to 1 MB (`JS::kMaxTaintedMessage`). **The bytes of a longer message have no taint**, since such a one is hardly ever a text. Above 4 KB the zone keeps no copy of the bytes but a hash of each 256 of them, so that a stream of video costs little. There a change by the page takes the taint of its block, and not only of the bytes that changed. So it is for each part of more than 4 KB that the page copies out of a message. An event that a script made is no message, and its bytes stay as they are. A text in it gets the source, as before.

**An answer that is read as a stream** is searched piece by piece, up to its first 1 MB. A value that two pieces share has taint only in the second one, since the page has the first one already. Its record is complete.

A character has the taint of its bytes, also in other encodings than UTF-8 and among bytes that are no text. Only there the character behind a range can have it too, when it has one byte.

A buffer without taint has a bit in its flags that is not set, and nothing else. A typed array that has no buffer object yet has its taint beside itself, until it gets one. A `SharedArrayBuffer` has no taint.

## Literals of long code

The literals of code that is compiled at once have the taint of their characters in the code, however long it is and whatever its source. So do the values of an answer that a page reads with `eval` or `Function`.

Firefox compiles most functions at their first call, joins literals in the parser and makes atoms of literals in optimized code. There **only a value of an attacker keeps its taint: a range with an attacker's source and at most 10,000 characters** (`AttackerTaintOf`, `kMaxValueLengthInCode`). A longer range is code and no value, such as the script that a page keeps in its storage. The sink that compiles the code, such as `eval`, `Function` or a script, reports the whole flow, so the input is not lost, but what such a function does with its literals after that shows no flow. In a script that is UTF-8 the unit is the byte.

The length of a single range counts. So a value of more than 10,000 characters inside one literal of a later function has no taint, and long code that `replace` has cut into short ranges keeps it.

## Text without taint

Nearly every text of a page has no taint, so such a text costs one test and nothing else. Code that changes a text follows these rules:

1. Ask `isTainted()` before a `TaintOperation` or its arguments are made. The place in the script alone takes longer than most string methods.
2. Do not copy a text only to add an operation to the copy, when there is none to add.
3. A stub of compiled code tests with `guardNotTaintedString`, and leaves a tainted text to the native that records the operation.
4. The functions of `StringTaint` that every string runs through have the test in the header, so a string without taint makes no call.

A script that writes `text.taint = [...]` changes the string itself, so each variable that holds this string sees the ranges. A range has only the part that is behind the one before it and within the text, in a build with assertions too. By rule 2 the result of a `replace` without a match, or of a `padStart` with nothing to fill, is the string that it was called on. A character of `split("")` or of a `for...of` loop is an atom, and a write to its `taint` does nothing. `String.tainted(text)` gives a string of its own.

What stays: a `JSString` is one pointer larger, and each short-lived one that C++ makes is noted for the next minor collection, which frees its taint.
