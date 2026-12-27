# Taint benchmark

A standalone benchmark for the data structures in `taint/Taint.{h,cpp}`. It
compiles `Taint.cpp` directly, so it needs nothing but a C++17 compiler; a
Firefox objdir is used for the real `mozilla/Assertions.h` if one happens to
exist, and a stub is generated otherwise.

```sh
./run.sh                     # benchmark the in-tree sources
./run.sh --src DIR           # benchmark another copy of taint/
./run.sh --compare DIR_A DIR_B
```

Set `BENCH_CPU` to pin to a different core (default 0).

For an A/B run, check the other revision out into a worktree and point at its
`taint` directory:

```sh
git worktree add /tmp/taint-base <revision>
taint/test/bench/run.sh --compare /tmp/taint-base/taint taint
```

## Reading the output

Each row is one scenario, modelled on the taint work Foxhound does while
browsing: building and extending flows, taking substrings, concatenating,
copying, per-character lookups, and mutating both tainted and untainted
strings.

**Trust `allocs/op` and `bytes/op`.** They are exact and identical across runs,
so a change of even one allocation is a real signal.

**Treat `ns/op` as a hint, not a result.** Run to run spread on an otherwise
idle machine has been measured at 20-30% for the shorter scenarios, which is
far larger than most changes worth making. A difference under about 10% here
means nothing on its own.

## What this benchmark cannot tell you

It measures the taint data structures in isolation. It has twice suggested a
change that did not survive contact with a real workload:

- Sharing the `TaintOperation` payload cut allocations by 61% here and
  regressed the browser by 36% on SunSpider's `date-format-xparb`, because it
  made construction allocate where it previously did not. Construction happens
  once per string operation; the copy that sharing avoids happens once per
  taint range, and there is usually one. The nodes do share it today, because a
  text with thousands of ranges took gigabytes otherwise. The construction still
  allocates nothing: the shared copy is made when a node takes the operation,
  so only for a tainted text. `date-format-xparb` takes the same time as before.
- Shrinking `JSString` looked like a 20% cell size reduction and was actually a
  redistribution that doubled the cost of a GC-heavy benchmark in the browser.

The scenarios here also over-represent operations that carry a script location
and arguments. That is the shape where copying is expensive, and it is not the
shape SpiderMonkey's hot paths use most.

So: use this to check that a change does what you think it does to the data
structures, then confirm the effect in a browser benchmark before believing it.
Correctness is covered separately by the gtest suite in `taint/test/gtest`.

## Structured clone in the JS shell

`structured_clone.js` times `serialize` and `deserialize` of objects with
untainted and tainted strings in the JS shell, which the release mozconfig
builds next to the browser. It prints the median, minimum and maximum time of
each case over 15 rounds, or the number of rounds given as its argument.

```sh
obj-tf-release/dist/bin/js taint/test/bench/structured_clone.js
```

For an A/B run, copy the shell of the other revision out of its objdir before
rebuilding, and alternate the two shells over a few runs, because a single run
moves by a few percent on a busy machine:

```sh
for run in 1 2 3; do
  /tmp/js-base taint/test/bench/structured_clone.js
  obj-tf-release/dist/bin/js taint/test/bench/structured_clone.js
done
```

The browser counterpart, with `postMessage` and IndexedDB, is
`taint/test/playwright/bench/structured_clone.mjs`.
