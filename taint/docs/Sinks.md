# Sinks: canary fallback

A sink reports a string that carries taint. Taint can get lost on the way, for
example through `charCodeAt` and `String.fromCharCode`, a `TypedArray`, or a
server that writes a value back. The canary fallback reports such a string
anyway when it holds a Foxtrot canary token, so that a flow whose chain broke
still reaches the sink as a report.

## The token

A token is `fx` followed by exactly 30 characters of `[a-z0-9]`, as Foxtrot's
`canary()` makes it. Matching gives the same result as the regular expression
`/fx[a-z0-9]{30}/g`: left to right, without overlap, and without a word
boundary, so a longer run starting with `fx` matches on its first 32
characters. The scanner is `JS::FindTaintCanaries` and `JS::HasTaintCanary` in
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
or a cached external string never gets it, and a tainted page string still gets
the sink operation in place, as before, so `eval` and `Function` keep that step
in later flows. A token across a range boundary becomes several ranges, each
with the same `canary` operation; group them by the token.

## Who triggers it

The fallback follows page code only, as input reports do. It adds nothing when
the sink is called from:

1. a script the debugger introduced, such as Playwright's init scripts and
   `page.evaluate`, so a harness that seeds canaries does not report them;
2. `taint_reporting.js`, or while a report is being dispatched;
3. privileged code (trusted principals);
4. a worker, or a stack without a scripted frame.

These checks run only after a token was found and the sink pref allows the
sink.

## Prefs

| Pref | Default | Effect |
|---|---|---|
| `tainting.source.canary` | `true` | Turns the fallback on, together with `tainting.active` |
| `tainting.sink.*` | `true` | Each sink's own pref also gates the fallback, `eval` and `Function.ctor` included |

## Cost

With the pref off, one relaxed load per sink call. With it on, an untainted
sink string of 32 or more units gets one SIMD search for `fx`. Event handler
attributes are scanned only after their name matched, and the insertion sinks
scan run-or-load attribute values and script and style text of the inserted
nodes, after the attribute name matched.
