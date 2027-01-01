# Sinks: canary fallback, compare-only taint and attribute writes

A sink reports a string that carries taint. Taint can get lost on the way, for
example through `charCodeAt` and `String.fromCharCode`, a `TypedArray`, or a
server that writes a value back. The canary fallback reports such a string
anyway when it holds a Foxtrot canary token, so that a flow whose chain broke
still reaches the sink as a report.

## The token

A token is `fx` followed by exactly 30 characters of `[a-z0-9]`, as Foxtrot's
`canary()` makes it. Matching goes left to right and without overlap, as with the
regular expression `/fx[a-z0-9]{30}/g`. A token needs no word boundary, so
`page` before it or `item` behind it do not matter. But in a long scrambled text
of small letters and digits `fx` stands by chance, so a run of these characters
has no token when more than 48 of them belong to none. The scanner is `JS::FindTaintCanaries` and `JS::HasTaintCanary` in
`js/public/friend/TaintCanary.h`. It searches for `fx` with the SIMD two-unit
search and checks the 30 following characters only at a hit, skips past a
failed run so that it stays linear, and stops after 64 tokens.

## When it applies

Every sink report ends in `JS_ReportTaintSink` (`js/src/jsapi.cpp`). For each
token in the sink string:

| The token's characters | Result |
|---|---|
| carry no taint | the `canary` operation with the reason `untainted` |
| carry taint, none from an attacker source (`kAttackerSources`) | the `canary` operation with the reason `no attacker source` |
| carry an attacker source on any character | nothing: the chain is intact |

An untainted string with such a token gets one report. A tainted string, which
is reported anyway, gets the operation added to its one report. A sink call
never gets a second report.

The `canary` operation is a source operation with the arguments
`[token, reason]` and the location of the sink call. It is overlaid on the
token's 32 characters of a copy of the sink string: the page's string, an atom
or a cached external string never gets it. The operation of the sink goes to a
copy as well, which `eval` and `Function` compile, so the literals of the code
keep that step. A token across a range boundary becomes several ranges, each
with the same `canary` operation; group them by the token.

## Who triggers it

The fallback follows page code only, as input reports do. It adds nothing when
the sink is called from:

1. a script the debugger introduced, such as Playwright's init scripts and
   `page.evaluate`, so a harness that seeds canaries does not report them;
2. a listener, while a report is being dispatched;
3. privileged code: the system principal, on the realm the sink runs in or
   on the calling frame's realm. Expanded principals and sandboxes, such as
   WebExtension and webcompat content scripts, are not excluded;
4. a worker, or a stack without a scripted frame.

These checks run only after a token was found and the sink pref allows the
sink.

## Prefs

| Pref | Default | Effect |
|---|---|---|
| `tainting.source.canary` | `true` | Turns the fallback on, together with `tainting.active` |
| `tainting.sink.*` | `true` | Each sink has its own pref, which also gates the fallback. A part in brackets follows a dot, such as `tainting.sink.fetch.header.key`, and that of `import()` is `tainting.sink.import`. `tainting.sink.eval` and `tainting.sink.Function.ctor` now gate the tainted reports of `eval` and `Function` too, through `JS::SetTaintSinkActiveCallback` |

`JS_ReportTaintSink` returns whether it dispatched a report, and the DOM's
reported marks follow that outcome. The shell's `setTaintCanaryFallback(on)`
turns the fallback on without the prefs, for jstests.

## What reports

Every token without an attacker source in the string a sink receives is
reported. For `element.append`, `prepend`, `before` and `after` with node
arguments, that string is the markup of the moved nodes, and of what runs or
loads something in their shadow roots. It is told once where a token runs or
loads something, also by the sink of an attribute such as `a.href`, and on every
such move elsewhere, as in a `class`. URL-carrying requests and storage
writes report whenever their copy of a token lost its taint.

The ways of insertion differ in what they tell. `append()`, `prepend()`,
`before()` and `after()` report the whole markup, so also a `title` or a text.
`appendChild()`, `insertBefore()`, `replaceChild()`, `replaceChildren()` and
`replaceWith()` report a node only when something in it runs, loads something or
names an element, since an input that is inserted as text, or as a `title`, can
do nothing. The text of a `<script>` counts whatever its type, also
`application/json`, since a page can change the type later.

## The stack of a report

`stack` has the frames of the flow, and behind them the part from before: who
registered the listener, the timer or the promise that is running now. Firefox keeps
that part when the page has a debugger, as under Playwright, or when
`javascript.options.asyncstack_capture_debuggee_only` is off.

Firefox loses it when the listener itself runs a loop of about ten rounds and more
before the sink. The loop goes on in compiled code, and that has an activation of its
own. A report has the part all the same (`SavedStacks::saveStackOfReport`). The stacks
that a page asks for, as `Error().stack`, stay as Firefox gives them.

With a debugger Firefox shows the part to the page itself too, which could tell from it
that it is watched. In Foxhound the strings of a page end in front of the part, as they do
without a debugger: `stack` of an `Error`, a `DOMException` and a `WebAssembly.Exception`,
and what `Error.captureStackTrace` writes (`JS::AsyncCallersForCurrentRealm`). The place of an
exception does not tell either: when the first function of the page in its stack is in the
part, as for `setTimeout([].forEach.bind([""], document.createElement, document))`,
`filename`, `lineNumber` and `columnNumber` of a `DOMException` and those of the `error`
event are empty.

Privileged code gets the part when it reads by a getter of its own, as with Xrays, but not
in a worker. What counts is the realm of the getter and not the script that asks, since
privileged code also calls listeners of the page. So the `stack` of a
`WebAssembly.Exception` never has the part, and neither has an `Error` that a page logs to
the console of DevTools, which calls the getter of the page. The stacks of uncaught errors,
of warnings and of taint reports come from saved frames, which have it.

A page gets the part itself when a debugger called `enableAsyncStack` for it, or when
`javascript.options.asyncstack_capture_debuggee_only` is off, as in the page tests of
Firefox.

A report behind such a loop looks for the part behind at most 500 frames, so that a deep
recursion with a sink at each level stays fast. It also gives up when a debugger evaluates
the sink in a function that it stopped. Then `stack_cut` is `true`: the part may be
missing, and a real caller may stand in its place. Without `stack_cut` the search did not
give up. The part can still be missing, because Firefox did not keep it or because the
page called the function itself.

One case is not told: a timer or a listener that is set behind such a loop takes the
stack of that moment along, which is the one of the page. So a report tells of the
listener that set the timer, and not who registered that listener.

## Cost

With the pref off, a DOM sink pays up to two relaxed loads and a thread check
for a string of 32 or more units, and a SpiderMonkey sink one relaxed load.
With it on, an untainted
sink string of 32 or more units gets one SIMD search for `fx`. Event handler
attributes are scanned only after their name matched. The insertion sinks scan
every attribute value of 32 or more units and script and style text of the
inserted nodes, and look at the name of the attribute only when they find
something.

With the attribute-write prefs on, each `setAttribute`, `setAttributeNS` and
`Attr` write tests its value and its name for an attacker source, and gives
each one of 32 or more units one token scan. A write that reports builds the
element's description. For an element without a parent, the description holds
every attribute, each value cut after 256 units.

## Compare-only taint

A source in `kCompareOnlySources` (`taint/Taint.h`), today only
`MessageEvent.origin`, exists for compare records
([InputReports.md](InputReports.md#comparisons)). Every node of a flow from it
has bit 31 of its cached source mask set (`TaintNode::compareOnlySourceMask`),
outside the attacker bits. `JS_ReportTaintSink` reports a copy of the sink
string without the ranges whose flow has that bit and no attacker source
(`JS::StripTaintHiddenFromSinks`), and the canary fallback works on that copy. So
`iframe.src = e.origin + "/x"` and `innerHTML = e.origin` report nothing,
`innerHTML = e.origin + e.data` reports the data ranges, and a token after an
origin gets an `untainted` canary report. A range that also carries an
attacker source, such as an origin string posted on to another frame, stays.
The page's own string keeps its taint, so its later comparisons still record.
If the copy cannot be made, the report is dropped. The DOM's sink pre-checks and its
run-or-load checks for insertions and reported marks count only the ranges a
report keeps (`HasSinkTaint`), so an origin in a link or frame URL neither
reports nor makes an insertion report flows that were already reported. An
origin that becomes a script URL, `importScripts` argument or worker URL is not
reported either.

## Attribute writes

Writes a page makes through the DOM attribute APIs report as two sinks:

| Sink | Reported string | Pref |
|---|---|---|
| `element.setAttribute` | the value | `tainting.sink.element.setAttribute` |
| `element.setAttribute(name)` | the name | `tainting.sink.element.setAttribute.name` |

The entry points are `Element.setAttribute` and `setAttributeNS` (the
overloads the bindings call, not the one DevTools uses), the `value`,
`nodeValue` and `textContent` setters of an attached `Attr`
(`Attr::SetValue`), and `setAttributeNode`, `setAttributeNodeNS`,
`NamedNodeMap.setNamedItem` and `setNamedItemNS` for the value a detached
`Attr` carried. A write to a detached `Attr` reports when it is attached.
Property setters that reflect an attribute (`el.id = v`), `toggleAttribute`
and `removeAttribute` report nothing.

A write reports, after it succeeded, when the string carries an attacker
source (`kAttackerSources`) or a canary token the fallback reports for page
code. A value whose taint comes only from other sources, such as
`fetch.json()`, reports nothing. The report carries every range of the
string. The sink operation's arguments are the name and the element's
description, in that order, the reverse of `eventHandler`'s. The name is the
one the page passed to `setAttribute`, the qualified name for
`setAttributeNS`, and the `Attr`'s qualified name (`Attr.name`) for `Attr`
and `setAttributeNode` writes. The description is the element's XPath, or for
an element without a parent its name, a number and its attributes, such as
`div@3 data-a="x"`.

A value that `eventHandler` reported during the write (an `on*` attribute,
also when written as `ONCLICK`) is not reported again. Each write keeps a
stack-scoped record (`AutoTaintAttributeWrite` in
`dom/tainting/nsTaintingUtils.h`) that the `eventHandler` report marks, so
nested writes from a report listener or a Trusted Types default policy count
separately. Other attribute sinks are not suppressed:
`a.setAttribute("href", v)` reports `a.href` and `element.setAttribute`. A
write sets no reported mark. `attributeChangedCallback` runs after the
binding returns, so a write reports before the writes its callback makes.

## Messages, forms and parameters

Some sinks get a value that holds several texts. Only the texts that hold an
attacker source or a canary token count, and one text for each set of attacker
sources is reported, since a message can hold hundreds of texts that all come
from one address. It is the longest one of the set, so that of `{id, url}` the
address is shown:

| Sink | Value | Texts |
|---|---|---|
| `window.postMessage`, also to a window of another site, `MessagePort.postMessage`, `BroadcastChannel.postMessage` | an object | all that are sent: at any depth, also what a getter gave, in `Map`s, `Set`s and errors |
| `fetch.body`, `XMLHttpRequest.send`, `navigator.sendBeacon(body)` | `FormData` | each field name and each value that is a text |
| the same three | `URLSearchParams` | the parameters as they are sent, as one text |
| the same three, `WebSocket.send`, and within a message | an `ArrayBuffer` or a view of one | the bytes, when they are UTF-8 and have an attacker source |

The set is that of the attacker sources of all ranges of the text. Other sources
do not count, and texts that hold only a canary token are one set, whatever the
token. The arguments of the sink's step are the target origin of the message or
the address of the request, the name of the channel or for a port an empty text,
and, when a report does not show everything, what is
left out:

| Text | Meaning |
|---|---|
| `23 more with the same sources` | So many further texts have this set of sources. A text in two fields counts twice |
| `, 4 more with other sources` | There were more than 16 sets, and so many texts have one that no report shows |
| `bytes 89744 to 93840 of 270024` | The text is only this part of the bytes |

Of more than 4 KB of bytes a report shows up to 4 KB around the first input of
each source, from 256 bytes before it. When the bytes around an input are no
UTF-8, as in a packed message, each input is a text of its own, without the
text that stands around it. So behind a binary header the names of the fields
are missing. Bytes that are no text make no report.

The texts of a message are collected while its clone is written. So a private
field, a symbol or a property that is not enumerable makes no report, and
neither does a message that cannot be cloned. The names of fields lose their
marks when the page makes the object, and the content of a `Blob`, a file or a
stream is not looked at. A message, a body or a parameter that is a
text is reported as before, with taint from any source.

The step of a message goes to the texts that are sent and to the one in the
report. A text of the page never gets the step of a sink, since it would have one
more after each use.

`postMessage` of a worker is no sink. The worker is code of the page, where the
text keeps its marks. A port that is closed sends nothing and has no report. The `port` of
a shared worker is a port like any other and has a report. So has a chunk that a
page writes into a stream that it has sent away, since it goes through a port: the
report says `MessagePort.postMessage`, though the page called `write`. `postMessage`
of a service worker and of its clients has none.

## Sinks in a worker

A flow into a sink of a worker has a `__taintreport` in the worker, and one more
outside of it:

| Worker | Who hears of the flow |
|---|---|
| dedicated, also inside of another one | the worker, and the window that it belongs to |
| shared | the worker, and each window that holds it, also in another process |
| service, or a dedicated one inside of a shared one | the worker alone |

The event of the window has the fields of any other report of this window, and
`worker`, the address of the worker. `str` has the marks and steps that it has in
the worker, `loc` is the address of the window, and `stack` is a text, since the
frames of a stack stay in their thread. The event of a dedicated worker comes
before what the worker posts after the sink. A window that was left hears
nothing. One that made several objects of a shared worker hears once.

Each report costs the page time, so a window gets at most 500 of a worker in a
second, and beside them the first five of each sink. So many flows of one sink do
not hide another. The next flow waits for a second, or until the worker ends, and
its report tells of all others by then: `dropped` is the number of flows that have
no report in the window, since the report before this one. In the worker nothing is
left out.

Whoever listens in the worker and in the window gets each flow twice, and leaves
out those with `worker` in the window.

Each sink of a page that a worker has as well tells the same there, with the same
name, argument and preference, also of [bytes](#messages-forms-and-parameters) in
a body, a socket or a message:

| Sinks | dedicated | shared | service |
|---|---|---|---|
| `eval`, `Function.ctor`, `setTimeout` and `setInterval` with a text, `import()` | yes | yes | yes |
| `importScripts`, which only workers have. A module and a service worker that runs refuse it, but it has told by then | yes | yes | yes |
| `fetch.url`, `fetch.body`, `fetch.header`, also of a `Request` and of `cache.add()` | yes | yes | yes |
| `XMLHttpRequest.open`, `.setRequestHeader`, `.send` | yes | yes | none there |
| `WebSocket`, `WebSocket.send`, `WebTransport`, `EventSource` | yes | yes | yes |
| `Worker` | yes | yes | none there |
| `MessagePort.postMessage`, `BroadcastChannel.postMessage`, `Blob` | yes | yes | yes |

A worker has no document, `location` to write, `window.open`, `localStorage`,
`sessionStorage`, `document.cookie` or `navigator.sendBeacon`. `postMessage()` of a
`Worker` and that of the dedicated worker itself have none on purpose, as said
above, neither in a page nor in a worker. These have no sink
in a page and none in a worker, since they run and load nothing with the text:
IndexedDB, `cache.put()` and notifications.

A service worker opens and navigates windows, which no other code does this way:

| Sink | Reported string |
|---|---|
| `clients.openWindow` | the address, as the worker gave it. A call without a click on a notification is refused and tells nothing |
| `client.navigate` | the address, as the worker gave it. The window can still refuse it |

The request of a worker is made in the main thread, where no script runs. So its
sinks are asked in the worker: those of `open()` and `setRequestHeader()` once the
main thread has taken the call, that of `send()` before.

## Cookies

| Sink | Reported string |
|---|---|
| `document.cookie` | what the page wrote |
| `cookieStore.set`, `cookieStore.delete` | the cookie as a page writes it into `document.cookie`: name, value, and domain and path when the page gave them, such as `id=1; path=/own`. A cookie that is deleted has no value. A service worker has these sinks too |

A call that the page is not allowed to make tells nothing.

## Style sheets

| Sink | Reported string |
|---|---|
| `CSSStyleSheet.insertRule` | the rule, also that of `insertRule()` of a group and of `appendRule()` of keyframes, and the selector with the block of `addRule()` |
| `CSSStyleSheet.replace` | the text of `replace()` and `replaceSync()` |
| `style.textContent` | what is written by `textContent` or `innerText` into a `<style>` that stands in a document, or by `data`, `nodeValue`, `appendData()`, `insertData()` and `replaceData()` into a text in it |

**These report only an input that an attacker controls, or a token.** Libraries write rules by the thousand, and a text of a server says little about them. On 118 recorded pages there were 2,646 calls of `insertRule()` and 24 of `replace()` and `replaceSync()`. Three of these texts had marks, all of answers of the server.

Every other way into a `<style>` has a sink: `innerHTML`, and the insertion of the element or of its text by `appendChild()`, `append()`, `range.insertNode()` and the like. These report marks of all sources. On the same pages this was so for 275 of the 278 marked texts. So a `<style>` outside of a document reports nothing until it is inserted, and no text is reported twice.

An `@import` has no sink of its own. Its address stands in one of these texts. `selectorText`, `media.mediaText`, `appendMedium()`, the name of keyframes and the source of a `FontFace` have no sink. Neither has `navigator.clipboard.writeText()`, since the text that it writes runs nothing and loads nothing.

## Editors and ranges

| Sink | Reported string |
|---|---|
| `document.execCommand` | the markup of `insertHTML` in an editable element or a document in `designMode`, after the insertion and as the page wrote it, as `innerHTML`. The argument is `insertHTML` |
| `Range.insertNode` | the markup of the node, as of `element.appendChild` |
| `Range.surroundContents` | the markup of the new parent with what it surrounds |
| `element.insertAdjacentElement` | the markup of the element |

A command that finds nothing editable, or that goes into an element with `contenteditable=plaintext-only`, an `<option>`, a `<textarea>` or an `<iframe>`, reports nothing. The last three sinks have the rules of `element.appendChild`: they report what runs or loads something when it comes into a document, and only what no sink has told. Properties and methods that insert are told as the method of a node that they stand for: `table.caption`, `table.tHead` and `moveBefore()` as `element.insertBefore`, `table.tFoot` as `element.appendChild`, `document.body` as `element.replaceChild`, and `select.add()`, `options.add()` and an option that is set by its index as one of the three.

The other commands have no sink of their own. `createLink` and `insertImage` are told once by `a.href` and `img.src`. `insertText` makes no markup, and what `foreColor`, `fontName` and `formatBlock` write runs nothing and loads nothing. `drop` and `paste` events of a script insert nothing, and `Document.parseHTMLUnsafe()` makes a document that runs nothing, whose nodes are told when they come into a page.

## Headers of a request

`fetch.header(key)` and `fetch.header(value)` tell a header once, when the page gives it to a request, with the address of the request as the argument:

1. In the second argument of `fetch()` or `new Request()`.
2. By `set()` or `append()` on the `headers` of a `Request`, as `XMLHttpRequest.setRequestHeader` does.

They do not wait for `fetch()`. A request with headers has always been told when it is made, also when nobody sends it, and at `fetch()` nothing would say which of its headers had been told by then. So a header that the page takes out again is told too.

`new Headers()` belongs to no request and tells nothing until it is given to one. `fetch(request)`, `new Request(request)` and `request.clone()` do not tell again what the request has. When its `headers` are given to another request in the second argument, that one tells them for itself.

The value is told as Latin-1, as the page reads it, and not as UTF-8.

## Addresses that navigate or load

| Sink | Reported string |
|---|---|
| `navigation.navigate` | the address, when the call was not refused. A page can still cancel the navigation in a `navigate` event |
| `location.hostname` | the host, as `location.host` |
| `button.formAction` | the `formaction` of a `button` or an `input`, set as a property or as an attribute. The element is the argument |
| `script.textContent` | what is written by `textContent` or `innerText` into a `<script>` of HTML or SVG, wherever it stands, and by `data`, `nodeValue`, `appendData()`, `insertData()` and `replaceData()` into a text in one, when the script starts by it. A script starts once, so what is written into its text later runs nothing and is not told. Nor is what is written into the text of a script with another type or outside of a page, which its insertion tells. One case is left: when the type changes in the page and then the text once more, the script runs all of its text, and only the last write is told |
| `a.ping`, `area.ping`, `frame.src`, `input.src`, `video.poster` | the attribute, set as a property or as an attribute. The element is the argument. `browser.send_pings` is off, so this browser sends no ping, but others do |
| `script.src`, `a.href`, `img.src` | in SVG too, for `href` and `xlink:href` of a `<script>`, an `<a>`, and an `<image>` or `<feImage>`, also by `href.baseVal` |
| `base.href` | the address that all relative ones of the page begin with from then on, also those of scripts. The element is the argument |
| `WebTransport` | the address it connects to. One that is not `https:` or has a fragment is refused and tells nothing |
| `importScripts` | each address |
| `Worker`, `SharedWorker`, `navigator.serviceWorker.register(url)`, `Worklet.addModule` | the address of the script as the page gave it, also in a `TrustedScriptURL`. The call has checked nothing yet, so one that is refused then is told too |
| `navigator.serviceWorker.register(scope)` | the scope, when the page gives one |
| `link.href` | the address of a `<link rel=stylesheet>` that stands in a document, when `href` or `rel` completes it. Outside of a document the insertion reports it. The element is the argument |
