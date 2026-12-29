# Internal Taint Implementation

See Taint.h for a detailed description of the internal taint classes and their usage.

## Sources and Sinks

### Sources

    grep -ir --exclude-dir=obj-* MarkTaintSource

In dom/base/nsLocation.cpp
* location.hash
* location.host
* location.hostname
* location.href
* location.origin
* location.pathname
* location.search

In dom/base/nsINode.cpp
* document.baseURI

In dom/base/nsDocument.cpp
* document.referrer
* document.documentURI
* document.cookie

In dom/base/nsGlobalWindow.cpp
* window.name

In js/src/jsapi.cpp, at sinks only (see [docs/Sinks.md](docs/Sinks.md))
* canary, on a Foxtrot canary token in a sink string whose characters carry
  no attacker source

In dom/events/MessageEvent.cpp, for compare records only, which sink reports
leave out (see [docs/InputReports.md](docs/InputReports.md#comparisons))
* MessageEvent.origin

In dom/html/HTMLScriptElement.cpp
* script.innerHTML

In dom/tainting/nsTaintingUtils.cpp, off unless `tainting.source.element.text`
is set (see [docs/TaintFlow.md](docs/TaintFlow.md#the-text-of-the-document))
* element.text

#### Partial taint flows
The following sinks are partial taint flows, which although not exploitable alone,
could be combined with other vulnerabilities. For example, the XHR response can
be exploited as part of a stored XSS attack.

In dom/xhr/XMLHttpRequestMainThread.cpp
* XMLHttpRequest.response

In dom/websocket/WebSocket.cpp
* WebSocket.MessageEvent.data (for a String payload)

In dom/base/PostMessageEvent.cpp
* window.postMessage

#### DOM Elements
HTML Input elements are a user-controlled input and could be used to inject
code into the DOM. Not sure if this can be exploited remotely though.

In dom/html/HTMLInputElement.cpp
* input.value for input elements (e.g. text box)

##### NB: the below elements have been disabled for now. They are only potentially dangerous
if an attacker has controlled the DOM.

In dom/html/nsGenericHTMLElement.cpp
* ~~element.getAttribute~~

In dom/base/Element.h
* ~~element.getAttribute~~

In dom/base/Element.cpp
* ~~element.getAttribute~~
* ~~element.getAttributeNS~~
* ~~element.innerHTML~~
* ~~element.outerHTML~~

#### Local and Sesssion Storage
The window.localStorage.getItem and window.sesssionStorage.getItem can be
vulnerable to stored DOM XSS attacks. The implementation is in three different
places depending on which type of storage is being used:

* dom/storage/SessionStorage.cpp
* dom/storage/LocalStorage.cpp
* dom/storage/PartitionedLocalStorage.cpp
* localstorage/LSObject.cpp

The LSObject.cpp is "next generation" storage, and can be switched on by
going to [](about:config) and looking for the ```dom.storage.next_gen``` option.

TODO: intercept the local storage call and add the taint information to storage
as well (e.g. via JSON?)


### Sinks

    grep -ir --exclude-dir=obj-* ReportTaintSink

In dom/base/Element.cpp
* Event handler
* outerHTML

The event handler sink (eventHandler) reports a tainted value of an event
handler attribute, such as onclick, when script sets the attribute. The
arguments of its sink operation are the element and the attribute name.
Handlers that the parser creates from tainted markup are reported by the
markup sink that parsed it, such as innerHTML.

In dom/base/Element.cpp, dom/base/Attr.cpp and dom/base/nsDOMAttributeMap.cpp,
for attribute writes whose value or name carries an attacker source or a
canary token (see [docs/Sinks.md](docs/Sinks.md))
* element.setAttribute
* element.setAttribute(name)

In dom/base/FragmentOrElement.cpp
* innerHTML

In dom/base/nsINode.cpp, for inserted nodes holding tainted data
* element.append
* element.prepend
* element.before
* element.after

In dom/base/nsINode.cpp, when script inserts nodes that become live, that is
nodes that get connected to a document, nodes adopted from another document,
or nodes moved into a connected script or style element, and the inserted
nodes, including the content of their shadow roots, carry run-or-load taint
that no sink reported yet. Insertions into documents loaded as data, such as
those of DOMParser, never report.
* element.appendChild
* element.insertBefore
* element.replaceChild
* element.replaceChildren
* element.replaceWith

Run-or-load taint is tainted data in one of these attributes, or in the text of
an HTML or SVG script or style element (`kRunOrLoadAttributes` and
`FindUnreportedRunOrLoadTaint` in dom/tainting/nsTaintingUtils.cpp):
* event handlers (any attribute starting with on)
* action, background, cite, codebase, data, formaction, href (also
  xlink:href), imagesrcset, manifest, ping, poster, src, srcdoc, srcset and
  style
* id and name, which can clobber DOM properties
* content and http-equiv of meta elements
* attributeName, begin, by, from, to and values of SVG elements

Each node is reported once: the insertion sinks mark the nodes they report,
innerHTML, outerHTML, insertAdjacentHTML, createContextualFragment and the
script text sinks mark the nodes they parse or create, and the attribute sinks
such as a.href mark their element if none of its other attributes carries
run-or-load taint. A mark covers the node's own attributes and text, not its
descendants. Setting one of the attributes above, or changing the node's text,
removes it.

A report of an insertion sink holds the markup of the inserted nodes, followed
by the markup of each node with run-or-load taint in their shadow roots, which
the markup of the inserted nodes does not contain. The nodes are marked only
once the report went out.

With the canary fallback on, a Foxtrot canary token without an attacker source
counts as run-or-load data too, and every sink reports a string whose token
lost its attacker taint, with a `canary` source operation on the token (pref
`tainting.source.canary`, see [docs/Sinks.md](docs/Sinks.md)). The pref of
every sink gates it, and `tainting.sink.eval`, `tainting.sink.Function.ctor`
and `tainting.active` now also gate the tainted reports of `eval`, `Function`
and `foxhound_sink`. The `source.src` and `source.srcset` sinks have
the prefs `tainting.sink.source.src` and `tainting.sink.source.srcset`.

In dom/base/Location.cpp
* location.hash
* location.host
* location.hostname
* location.href
* location.pathname
* location.port
* location.protocol
* location.search
* location.assign

In dom/html/nsHTMLDocument.cpp
* document.cookie
* document.write

In dom/base/nsGlobalWindow.cpp
* setInterval
* setTimeout

In dom/html/HTMLScriptElement.cpp
* script.innerHTML
* script.text
* script.src

In dom/html/HTMLImageElement.cpp
* img.src
* img.srcset

In dom/html/HTMLIFrameElement.cpp
* iframe.src

In dom/html/HTMLEmbedElement.cpp
* embed.src

In dom/html/HTMLAreaElement.cpp
* area.href

In dom/html/HTMLObjectElement.cpp
* object.data

In dom/html/HTMLTrackElement.cpp
* track.src

In dom/html/HTMLAnchorElement.cpp
* a.href

In js/src/builtin/Eval.cpp
* eval

In js/src/jsfun.cpp
* Function.ctr

#### Partial taint flows
The following sinks are partial taint flows, which although not exploitable alone,
could be combined with other vulnerabilities.

In dom/xhr/XMLHttpRequestMainThread.cpp
* XMLHttpRequest.open(url)
* XMLHttpRequest.open(username)
* XMLHttpRequest.open(password)
* XMLHttpRequest.send
* XMLHttpRequest.setRequestHeader(value)
* XMLHttpRequest.setRequestHeader(name)


In dom/websocket/WebSocket.cpp
* WebSocket.send (for a String payload)

In dom/events/MessageEvent.cpp
* window.MessageEvent

#### Local and Session Storage
The window.localStorage.setItem is a potential sink. As with sources,
the implementation is in three different places depending on which type of
storage is being used:

* dom/storage/LocalStorage.cpp
* dom/storage/PartitionedLocalStorage.cpp
* localstorage/LSObject.cpp
* dom/storage/SessionStorage.cpp

## Structured clone

Strings keep their taint through structured clone, for example through
structuredClone, history.pushState and history.replaceState, postMessage to a
window, a worker or a MessagePort, and IndexedDB. In js/src/vm/StructuredClone.cpp
the writer puts a taint record (tag SCTAG_STRING_TAINT) ahead of each tainted
string or String object, and the reader sets the taint on the string that
follows. The record holds the taint ranges and each node of their flows once
per clone buffer, so the clone shares nodes the way the original flows do.
Property names are atoms and do not keep taint.

The taint of one buffer is limited, so that a hostile buffer fails the read
instead of making the reader allocate without bound: a string inside a record
holds at most 2^20 characters, an operation at most 1024 arguments, and the
reader allocates about 256 MiB at most for the records of one buffer, which
allows 2^20 nodes. The writer stays within these limits. It cuts longer
strings, drops the extra arguments, and leaves out the newest nodes of a flow
that does not fit, so that the flow keeps its source.

MessageEvent.data (dom/events/MessageEvent.cpp) marks every string in the data
with a MessageEvent source, on top of the cloned flow, on the first read for
which the source is on. That includes the strings nested in objects, arrays,
Map and Set entries, String objects and errors. The walk visits each object
once and at most 2^22 values. Privileged script is no source while
tainting.skipChromeSources is set, so a read by it, or one while
tainting.source.MessageEvent is off, marks nothing and leaves the marking to
the next read.

Messages between a page and a dedicated worker that it started are no source, in
neither direction, because nobody else can send them. Their strings keep the
taint that they have, so an address that a worker sends back is still an
address. A worker can also send an input that lost its taint there: read out of
the answer to a request, decoded from bytes or a Blob, built from character
codes, or as part of an error message. The page then gets it without taint.

An event that a script made with the MessageEvent constructor stays a source, as
it is a way to test a listener. When its data is a text, the event gets a marked
copy, and the text that the script holds stays as it is. The strings in an
object are marked where they are.

## Modified string classes

This is a hopefully complete list of all the different string classes that where patched throughout the engine.

Spidermonkey

* JSString and all its subclasses (js/src/vm/String.h)
    - Inherit from TaintableString
* StringBuffer (js/src/vm/StringBuffer.h)
    - Inherits from TaintableString
* shadow::String (js/src/jsfriendapi.h)

XPCOM

* nsAString and nsACString (xpcom/string/nsTSubstring.h)
    - Inherits from TaintableString
* nsStringBuffer (xpcom/string/nsStringBuffer.h)
    - Inherits from TaintableString
* nsFakeStringBuffer (xpcom/ds/nsStaticAtom.h)
* nsTSubstringTuple (xpcom/string/nsTSubstringTuple.h)
    - Just added taint() to compute the combined taint information

Note: The frozen string API is not taint aware, only the internal API.

Gecko

* FakeString (dom/bindings/BindingUtils.h)
    - Inherits from TaintableString
* nsTextFragment (dom/base/nsTextFragment.h)
    - Inherits from TaintableString

## More Information
More specific internal documentation can be found in the [docs](docs) folder.

## References

### Mozilla internal String guide
https://developer.mozilla.org/en-US/docs/Mozilla/Tech/XPCOM/Guide/Internal_strings