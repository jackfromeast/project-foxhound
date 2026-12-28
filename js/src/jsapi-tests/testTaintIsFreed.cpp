/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/Atomics.h"
#include "mozilla/Sprintf.h"

#include <string.h>

#include "builtin/TestingFunctions.h"
#include "gc/GCRuntime.h"
#include "js/AllocationLogging.h"
#include "jsapi-tests/tests.h"
#include "vm/JSContext.h"

// Foxhound: a string has to free its taint, wherever the garbage collector
// moved it and however it ends. Only a build with assertions counts the taint,
// so there is nothing to test in others.
#ifdef DEBUG

// The strings are finalized on another thread.
static mozilla::Atomic<int32_t> gLiveTaints(0);

static void CountTaint(void*, const char* type, uint32_t) {
  if (!strcmp(type, "StringTaint")) {
    gLiveTaints++;
  }
}

static void UncountTaint(void*, const char* type, uint32_t) {
  if (!strcmp(type, "StringTaint")) {
    gLiveTaints--;
  }
}

// Taints the string itself, where String.tainted() makes a new one.
static bool Mark(JSContext* cx, unsigned argc, JS::Value* vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  JSString* string = args[0].toString();
  JS_SetStringTaint(
      cx, string, SafeStringTaint(0, string->length(), TaintOperation("test")));
  args.rval().setString(string);
  return true;
}

// Taints the strings within an object where they are, as an event does with its
// data.
static bool MarkWithin(JSContext* cx, unsigned argc, JS::Value* vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  JS_MarkTaintSource(cx, args[0], TaintOperation("test"));
  args.rval().set(args[0]);
  return true;
}

static const char kHelpers[] = R"js(
  const letters = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz";
  const long = "z".repeat(3000);
  // Two texts are not equal, and |wide| ones have characters of two bytes.
  const textOf = (i, length, wide) =>
    ((wide ? "\u0436" : "0") + String(i).padStart(3, "0") + letters).slice(0, length);
  const tainted = text => String.tainted(text, "test");

  const joined = (left, right) => left + right;
  for (let i = 0; i < 5000; i++) {
    joined("a" + i, "b");
  }

  // How a string that begins with |text| is made. What it is made of dies, if it
  // is not in |extra|.
  const makers = {
    source: text => tainted(text),
    sliceOfLost: text => tainted(text + long).slice(0, text.length),
    sliceOfKept(text, extra) {
      const base = tainted(text + long);
      extra.push(base);
      return base.slice(0, text.length);
    },
    sliceOfSlice: text => tainted("ab" + text + long).slice(1, 2000).slice(1, 1 + text.length),
    sliceOfTenured(text) {
      const base = tainted(text + long);
      minorgc();
      return base.slice(0, text.length);
    },
    rope: text => tainted(text.slice(0, 5)) + tainted(text.slice(5)),
    // The inner rope is a part of the outer one, which is made flat.
    ropeInRope(text) {
      const inner = tainted(text.slice(0, 5)) + tainted(text.slice(5));
      /x/.test(inner + long);
      return inner;
    },
    // The text of the first one is taken over by the second one.
    extensible(text, extra) {
      let string = tainted(text.slice(0, 5));
      for (const char of text.slice(5)) {
        string += tainted(char);
        /x/.test(string);
        extra.push(string);
      }
      return string;
    },
    key(text, extra) {
      const string = JSON.parse(tainted(JSON.stringify([text])))[0];
      extra.push({ [string]: 1 }, string in {});
      return string;
    },
    equal(text, extra) {
      extra.push(tainted(text + long).slice(0, text.length));
      return tainted(text + long).slice(0, text.length);
    },
    // Compiled code makes the joined string itself, and the nursery does not know it.
    joinedAndMarked: text => markWithin({ value: joined(text.slice(0, 5), text.slice(5)) }).value,
    joinedAndWritten(text) {
      const string = joined(text.slice(0, 5), text.slice(5));
      string.taint = tainted(text).taint;
      return string;
    },
    joinedAndSet(text) {
      const string = joined(text.slice(0, 5), text.slice(5));
      setTaintRanges(string, [[0, text.length]], tainted(text));
      return string;
    },
    stringBuffer: text => mark(newString(text + long, { newStringBuffer: true })),
    external: text => mark(newString(text, { external: true })),
    withCapacity: text => mark(newString(text + long, { capacity: 5000 })),
    sliceOfExternal: text => mark(newString(text + long, { external: true })).slice(0, text.length),
    changed: text => tainted(text.toUpperCase() + long).slice(0, text.length).toLowerCase(),
  };

  // Makes strings with a collection behind each |every|, and looks at the text
  // and at the taint of all that are still held.
  function run(maker, length, wide, isKept, collect, every) {
    let kept = [];
    const look = () => {
      for (const [i, string] of kept) {
        const ranges = string.taint;
        if (!string.startsWith(textOf(i, length, wide)) || ranges[0]?.begin !== 0 || ranges.at(-1).end !== string.length) {
          // A text, since the harness cannot print an error with assertions.
          throw `${maker} ${length}: ${string} ${JSON.stringify(ranges.map(r => [r.begin, r.end]))}`;
        }
      }
    };
    for (let i = 0; i < 25; i++) {
      const extra = [];
      const string = makers[maker](textOf(i, length, wide), extra);
      if (isKept) {
        kept.push([i, string, extra]);
      }
      if (i % every === 0) {
        collect();
        look();
      }
      if (kept.length > 8) {
        kept = [];
      }
    }
  }
)js";

BEGIN_TEST(testTaintIsFreed) {
  static bool isCounting = false;
  if (!isCounting) {
    isCounting = true;
    JS::SetLogCtorDtorFunctions(CountTaint, UncountTaint);
  }
  CHECK(js::DefineTestingFunctions(cx, global, false, false));
  CHECK(JS_DefineFunction(cx, global, "mark", Mark, 1, 0));
  CHECK(JS_DefineFunction(cx, global, "markWithin", MarkWithin, 1, 0));
  EXEC(kHelpers);

  JS::RootedValue names(cx);
  EVAL("Object.keys(makers).join()", &names);
  JS::RootedString string(cx, names.toString());
  JS::UniqueChars chars = JS_EncodeStringToLatin1(cx, string);
  CHECK(chars);
  bool isGood = true;
  for (char* name = strtok(chars.get(), ","); name;
       name = strtok(nullptr, ",")) {
    // The first round makes what lasts, as the last match of an expression.
    CHECK(run(name));
    const int32_t before = liveTaints();
    CHECK(run(name));
    const int32_t left = liveTaints() - before;
    if (left) {
      fprintf(stderr, "%s leaves %d taints\n", name, left);
      isGood = false;
    }
  }
  CHECK(isGood);
  return true;
}

int32_t liveTaints() {
  JS_GC(cx);
  cx->runtime()->gc.waitBackgroundSweepEnd();
  return gLiveTaints;
}

// 24 and 32 characters of one byte are the most in the two kinds of cells that
// hold their characters, 12 and 16 those of two bytes.
bool run(const char* maker) {
  char code[1024];
  SprintfLiteral(code, R"js(
    for (const length of [12, 13, 16, 24, 25, 32, 33, 70]) {
      for (const wide of [false, true]) {
        const runIt = (...how) => run("%s", length, wide, ...how);
        runIt(false, minorgc, 7);
        runIt(true, minorgc, 1);
        runIt(true, minorgc, 7);
        runIt(true, () => gc(), 12);
        runIt(true, () => gc(undefined, "shrinking"), 24);
      }
    })js",
                 maker);
  EXEC(code);
  return true;
}
END_TEST(testTaintIsFreed)

#endif  // DEBUG
