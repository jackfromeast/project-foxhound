/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include <stdio.h>
#include <string>

#include "jsapi.h"
#include "jstaint.h"

#include "gc/Zone.h"
#include "js/ArrayBuffer.h"
#include "js/experimental/TypedData.h"
#include "js/friend/BufferTaint.h"
#include "js/StructuredClone.h"
#include "jsapi-tests/tests.h"

#include "vm/ArrayBufferObject.h"
#include "vm/ArrayBufferViewObject.h"

#include "vm/JSContext-inl.h"

// Foxhound: the taint of the bytes of a buffer, see js/friend/BufferTaint.h.
class BufferTaintTest : public jsapitest::RuntimeTest {
 protected:
  // Makes an array |name| of the letters a, b, c and so on, with the taint of
  // |sources|: a source from a byte up to another one.
  struct Source {
    uint32_t begin;
    uint32_t end;
    const char* name;
  };
  bool makeArray(const char* name, uint32_t length,
                 std::initializer_list<Source> sources) {
    JS::RootedObject array(cx, JS_NewUint8Array(cx, length));
    CHECK(array);
    {
      JS::AutoCheckCannotGC nogc;
      bool isShared;
      uint8_t* data = JS_GetUint8ArrayData(array, &isShared, nogc);
      for (uint32_t i = 0; i < length; i++) {
        data[i] = 'a' + i % 26;
      }
    }
    CHECK(JS_DefineProperty(cx, global, name, array, JSPROP_ENUMERATE));
    return taint(array, length, sources);
  }

  bool taint(JS::HandleObject obj, uint32_t length,
             std::initializer_list<Source> sources) {
    SafeStringTaint taint;
    for (const Source& source : sources) {
      TaintOperation operation(source.name);
      operation.setSource();
      taint.append(TaintRange(source.begin, source.end, TaintFlow(operation)));
    }
    JS::SetTaintOfBytes(obj, length, taint);
    return true;
  }

  // The ranges of what |code| gives, as in "0-3 one, 5-6 two, changed".
  std::string rangesOf(const char* code) {
    JS::RootedValue value(cx);
    if (!evaluate(code, __FILE__, __LINE__, &value) || !value.isObject()) {
      return "no object";
    }
    JS::AutoCheckCannotGC nogc;
    std::string ranges;
    bool changed;
    for (const TaintRange& range :
         JS::GetTaintOfBytes(&value.toObject(), &changed, nogc)) {
      ranges += std::to_string(range.begin()) + "-" +
                std::to_string(range.end()) + " " +
                range.flow().source().name() + ", ";
    }
    if (changed) {
      return ranges + "changed";
    }
    return ranges.substr(0, ranges.empty() ? 0 : ranges.size() - 2);
  }

  bool checkRanges(const char* code, const char* wanted) {
    const std::string ranges = rangesOf(code);
    if (ranges != wanted) {
      fprintf(stderr, "%s: \"%s\", wanted \"%s\"\n", code, ranges.c_str(),
              wanted);
    }
    return ranges == wanted;
  }

  bool isKnown(const char* code) {
    JS::RootedValue value(cx);
    if (!evaluate(code, __FILE__, __LINE__, &value) || !value.isObject()) {
      return false;
    }
    JS::AutoCheckCannotGC nogc;
    return JS::AreBytesKnown(&value.toObject(), nogc);
  }

  bool hasEntry(const char* code) {
    JS::RootedValue value(cx);
    if (!evaluate(code, __FILE__, __LINE__, &value) || !value.isObject()) {
      return false;
    }
    JSObject& obj = value.toObject();
    return obj.is<js::ArrayBufferObject>()
               ? obj.as<js::ArrayBufferObject>().hasTaintEntry()
               : obj.as<js::ArrayBufferViewObject>().hasTaintEntry();
  }

  js::ArrayBufferViewObject* view(const char* code) {
    JS::RootedValue value(cx);
    return evaluate(code, __FILE__, __LINE__, &value)
               ? &value.toObject().as<js::ArrayBufferViewObject>()
               : nullptr;
  }

  bool noteKnown(const char* name) {
    JS::RootedValue value(cx);
    CHECK(JS_GetProperty(cx, global, name, &value));
    JS::RootedObject obj(cx, &value.toObject());
    JS::NoteKnownBytes(obj);
    return true;
  }
};

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_ViewsAndStores) {
  // One that holds its bytes itself, and one that is too long for that.
  for (const uint32_t length : {24u, 4000u}) {
    CHECK(makeArray("a", length, {{4, 12, "one"}, {12, 20, "two"}}));
    CHECK(checkRanges("a", "4-12 one, 12-20 two"));
    CHECK(checkRanges("a.buffer", "4-12 one, 12-20 two"));
    CHECK(checkRanges("a.subarray(6, 14)", "0-6 one, 6-8 two"));
    CHECK(checkRanges("new DataView(a.buffer, 10, 1)", "0-1 one"));
    CHECK(checkRanges("new Uint16Array(a.buffer, 2, 2)", "2-4 one"));
    CHECK(checkRanges("a.subarray(20)", ""));

    // The same byte again changes nothing.
    EXEC("a[5] = a[5];");
    CHECK(checkRanges("a", "4-12 one, 12-20 two"));
    // Three bytes are left in front of the store and four behind it.
    EXEC("a[7] = 0;");
    CHECK(checkRanges("a", "8-12 one, 12-20 two, changed"));
    // But all three have their taint for who asks for them alone.
    CHECK(checkRanges("a.subarray(4, 7)", "0-3 one"));
    EXEC("for (let i = 0; i < 20; i++) a[i] = 1;");
    CHECK(checkRanges("a", "changed"));
  }
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_ViewsAndStores)

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_StoresOfCompiledCode) {
  CHECK(makeArray("a", 100, {{0, 100, "one"}}));
  EXEC(
      "function write(array, at, value) { array[at] = value; }\n"
      "const other = new Uint8Array(100);\n"
      "for (let i = 0; i < 5000; i++) write(other, i % 100, i);\n"
      "for (let i = 50; i < 100; i++) write(a, i, 0);");
  CHECK(checkRanges("a", "0-50 one, changed"));
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_StoresOfCompiledCode)

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_NewTaintTakesThePlace) {
  CHECK(makeArray("a", 24, {{2, 22, "one"}}));
  EXEC("var middle = a.subarray(8, 16);");
  JS::RootedValue middle(cx);
  CHECK(JS_GetProperty(cx, global, "middle", &middle));
  JS::RootedObject view(cx, &middle.toObject());

  CHECK(taint(view, 4, {{1, 3, "two"}}));
  CHECK(checkRanges("a", "2-8 one, 9-11 two, 12-22 one"));
  // Bytes without any.
  CHECK(taint(view, 8, {}));
  CHECK(checkRanges("a", "2-8 one, 16-22 one"));
  // A range that goes on behind the bytes.
  CHECK(taint(view, 2, {{0, 100, "three"}}));
  CHECK(checkRanges("a", "2-8 one, 8-10 three, 16-22 one"));
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_NewTaintTakesThePlace)

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_KnownBytes) {
  CHECK(makeArray("a", 5000, {{0, 5, "one"}}));
  CHECK(!isKnown("a"));
  CHECK(noteKnown("a"));
  CHECK(isKnown("a"));
  CHECK(isKnown("a.subarray(100, 200)"));
  EXEC("a[150] = 0;");
  CHECK(!isKnown("a"));
  CHECK(!isKnown("a.subarray(100, 200)"));
  // Far from the store.
  CHECK(isKnown("a.subarray(3000, 3100)"));
  // A view of a part says nothing of the others.
  EXEC("var part = new Uint8Array(50).subarray(5);");
  CHECK(noteKnown("part"));
  CHECK(!isKnown("part"));
  // One without taint is known too.
  EXEC("var clean = new Uint8Array(5);");
  CHECK(noteKnown("clean"));
  CHECK(isKnown("clean"));
  CHECK(checkRanges("clean", ""));
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_KnownBytes)

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_ManyKnownBuffers) {
  AutoLeaveZeal leave(cx);
  JS_GC(cx);
  js::BufferTaintTable& table = cx->zone()->bufferTaint();
  constexpr uint32_t kMost = js::BufferTaintTable::kMaxAddedWithoutTaint;
  CHECK(makeArray("a", 24, {{4, 12, "one"}}));

  // All of them live, and long enough to have a buffer, which notes nothing in
  // itself.
  JS::RootedVector<JSObject*> arrays(cx);
  for (uint32_t i = 0; i <= kMost; i++) {
    JSObject* array = JS_NewUint8Array(cx, 200);
    CHECK(array && arrays.append(array));
    if (i == kMost) {
      CHECK_EQUAL(table.count(), kMost + 1);
    }
    JS::NoteKnownBytes(array);
  }
  // The one with taint and the last one.
  CHECK_EQUAL(table.count(), 2u);
  CHECK(checkRanges("a", "4-12 one"));
  JS::AutoCheckCannotGC nogc;
  CHECK(JS::AreBytesKnown(arrays[kMost], nogc));
  CHECK(!JS::AreBytesKnown(arrays[0], nogc));
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_ManyKnownBuffers)

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_LivesAsLongAsTheBuffer) {
  // The counts depend on when arrays die.
  AutoLeaveZeal leave(cx);
  JS_GC(cx);
  js::BufferTaintTable& table = cx->zone()->bufferTaint();
  CHECK_EQUAL(table.count(), 0u);

  CHECK(makeArray("a", 24, {{4, 12, "one"}}));
  EXEC("var all = [];");
  for (uint32_t i = 0; i < 100; i++) {
    CHECK(makeArray("b", 24, {{0, 24, "two"}}));
    EXEC("if (all.length < 10) all.push(b);");
  }
  // The last one is still in |b|. The arrays have no buffer object, so they die
  // young.
  cx->minorGC(JS::GCReason::API);
  CHECK_EQUAL(table.count(), 12u);
  CHECK(checkRanges("a", "4-12 one"));
  // Now one has one, and the entry is that of the buffer.
  EXEC("a.buffer;");
  CHECK_EQUAL(table.count(), 12u);
  CHECK(checkRanges("a", "4-12 one"));
  JS_GC(cx);
  CHECK_EQUAL(table.count(), 12u);
  CHECK(checkRanges("a", "4-12 one"));

  // This one moves them.
  JS::PrepareForFullGC(cx);
  JS::NonIncrementalGC(cx, JS::GCOptions::Shrink, JS::GCReason::API);
  CHECK_EQUAL(table.count(), 12u);
  CHECK(checkRanges("a", "4-12 one"));
  CHECK(checkRanges("all[9]", "0-24 two"));

  EXEC("a = b = all = null;");
  JS_GC(cx);
  CHECK_EQUAL(table.count(), 0u);
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_LivesAsLongAsTheBuffer)

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_NoBytesLeft) {
  CHECK(makeArray("a", 24, {{4, 12, "one"}}));
  // An empty view, also one within the tainted bytes.
  for (const char* empty : {"a.subarray(8, 8)", "a.subarray(4, 4)",
                            "a.subarray(12, 12)", "a.subarray(24)"}) {
    CHECK(checkRanges(empty, ""));
  }
  EXEC("new Uint8Array(24).set(a.subarray(8, 8), 5);");
  EXEC("var detached = a.buffer; detached.transfer();");
  CHECK(checkRanges("detached", ""));
  CHECK(checkRanges("a", ""));

  EXEC("var resized = new ArrayBuffer(24, {maxByteLength: 48});");
  JS::RootedValue value(cx);
  CHECK(JS_GetProperty(cx, global, "resized", &value));
  JS::RootedObject resized(cx, &value.toObject());
  EXEC("new Uint8Array(resized).fill(97);");
  CHECK(taint(resized, 24, {{4, 20, "one"}}));
  EXEC("resized.resize(10);");
  CHECK(checkRanges("resized", "4-10 one"));
  EXEC("resized.resize(40);");
  CHECK(checkRanges("resized", "4-10 one, changed"));
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_NoBytesLeft)

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_Copies) {
  EXEC("function changed(array, change) { change(array); return array; }");
  for (const uint32_t length : {24u, 4000u}) {
    CHECK(makeArray("a", length, {{4, 12, "one"}, {12, 20, "two"}}));
    const char* all = "4-12 one, 12-20 two";
    CHECK(checkRanges("a.slice()", all));
    CHECK(checkRanges("a.slice(2, 14)", "2-10 one, 10-12 two"));
    CHECK(checkRanges("a.buffer.slice(2, 14)", "2-10 one, 10-12 two"));
    CHECK(checkRanges("new Uint8Array(a)", all));
    CHECK(checkRanges("new Int8Array(a)", all));
    CHECK(checkRanges("a.toReversed().toReversed()", ""));
    CHECK(checkRanges("a.with(5, 0)", "6-12 one, 12-20 two, changed"));
    // Each byte is two now.
    CHECK(checkRanges("new Uint16Array(a)", ""));

    // Into one without a buffer object and one with it.
    CHECK(
        checkRanges("changed(new Uint8Array(90), to => "
                    "to.set(a.subarray(0, 24), 3))",
                    "7-15 one, 15-23 two"));
    CHECK(
        checkRanges("changed(new Uint8Array(new ArrayBuffer(90), 5), to => "
                    "to.set(a.subarray(8, 24), 3)).buffer",
                    "8-12 one, 12-20 two"));
    // Bytes without taint take the place.
    CHECK(
        checkRanges("changed(a.slice(), to => "
                    "to.set(new Uint8Array(4), 8))",
                    "4-8 one, 12-20 two"));
    // Within one array, to both sides.
    CHECK(checkRanges("changed(a.slice(), to => to.copyWithin(6, 4, 12))",
                      "4-14 one, 14-20 two"));
    CHECK(checkRanges("changed(a.slice(), to => to.copyWithin(2, 6))",
                      "2-8 one, 8-16 two"));
    CHECK(
        checkRanges("changed(a.slice(), to => "
                    "to.set(to.subarray(4, 12), 6))",
                    "4-14 one, 14-20 two"));

    CHECK(checkRanges("a.slice().buffer.transfer()", all));
    CHECK(checkRanges("a.slice().buffer.transfer(14)", "4-12 one, 12-14 two"));
    CHECK(checkRanges("a.slice().buffer.transfer(5000)", all));
    CHECK(
        checkRanges("changed(new ArrayBuffer(24, {maxByteLength: 5000}), "
                    "to => new Uint8Array(to).set(a.subarray(0, 24)))"
                    ".transfer(16)",
                    "4-12 one, 12-16 two"));
  }

  // A copy of known bytes is not known, so that a plain one asks for nothing.
  // At worst its bytes are looked for among those of the inputs.
  for (const uint32_t length : {50u, 500u}) {
    CHECK(makeArray("clean", length, {}));
    CHECK(noteKnown("clean"));
    CHECK(isKnown("clean"));
    CHECK(!isKnown("clean.slice()"));
    CHECK(!hasEntry("clean"));
    CHECK(!hasEntry("clean.slice()"));
  }
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_Copies)

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_CopiesOfCompiledCode) {
  CHECK(makeArray("a", 24, {{4, 12, "one"}, {12, 20, "two"}}));
  // The last rounds take the array with taint.
  EXEC(
      "const plain = new Uint8Array(24);\n"
      "function set(from) { const to = new Uint8Array(30); to.set(from, 2); "
      "return to; }\n"
      "function setPart(from) { const to = new Uint8Array(30); "
      "to.set(from.subarray(2, 14), 1); return to; }\n"
      "function slice(from) { return from.slice(2, 14); }\n"
      "function copy(from) { return new Uint8Array(from); }\n"
      "function run(f) { let last; for (let i = 0; i < 3000; i++) "
      "last = f(i < 2990 ? plain : a); return last; }");
  CHECK(checkRanges("run(set)", "6-14 one, 14-22 two"));
  CHECK(checkRanges("run(setPart)", "3-11 one, 11-13 two"));
  CHECK(checkRanges("run(slice)", "2-10 one, 10-12 two"));
  CHECK(checkRanges("run(copy)", "4-12 one, 12-20 two"));
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_CopiesOfCompiledCode)

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_MemoryOfWebAssembly) {
  CHECK(makeArray("a", 24, {{4, 12, "one"}, {12, 20, "two"}}));
  EXEC(
      "var memory = new WebAssembly.Memory({initial: 1, maximum: 4});\n"
      "new Uint8Array(memory.buffer).set(a, 100);");
  CHECK(checkRanges("memory.buffer", "104-112 one, 112-120 two"));
  // It has a new buffer now.
  EXEC("var old = memory.buffer; memory.grow(1);");
  CHECK(checkRanges("memory.buffer", "104-112 one, 112-120 two"));
  CHECK(checkRanges("old", ""));
  EXEC(
      "if (memory.toResizableBuffer) { memory.toResizableBuffer(); "
      "memory.grow(1); }");
  CHECK(checkRanges("memory.buffer", "104-112 one, 112-120 two"));
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_MemoryOfWebAssembly)

BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_Clones) {
  for (const uint32_t length : {24u, 4000u}) {
    CHECK(makeArray("a", length, {{4, 12, "one"}, {12, 20, "two"}}));
    CHECK(makeArray("b", length, {{0, 5, "three"}}));
    CHECK(makeText("text", "four"));
    EXEC("var all = {text, part: a.subarray(6, 14), a, buffer: b.buffer};");
    CHECK(clone("undefined"));
    CHECK(checkRanges("cloned.a", "4-12 one, 12-20 two"));
    CHECK(checkRanges("cloned.part", "0-6 one, 6-8 two"));
    CHECK(checkRanges("cloned.buffer", "0-5 three"));
    CHECK(checkText());
    CHECK(checkRanges("a", "4-12 one, 12-20 two"));

    // The buffers that move are written behind the text and read before it.
    CHECK(clone("[a.buffer, new ArrayBuffer(8), b.buffer]"));
    CHECK(checkRanges("cloned.a", "4-12 one, 12-20 two"));
    CHECK(checkRanges("cloned.part", "0-6 one, 6-8 two"));
    CHECK(checkRanges("cloned.buffer", "0-5 three"));
    CHECK(checkText());
    CHECK(checkRanges("a", ""));
    CHECK(checkRanges("b", ""));
  }
  return true;
}

bool makeText(const char* name, const char* source) {
  JS::RootedString text(cx, JS_NewStringCopyZ(cx, "a text"));
  CHECK(text);
  TaintOperation operation(source);
  operation.setSource();
  JS_SetStringTaint(cx, text, SafeStringTaint(2, 6, operation));
  return JS_DefineProperty(cx, global, name, text, JSPROP_ENUMERATE);
}

// The text of the clone has its own source.
bool checkText() {
  JS::RootedValue text(cx);
  EVAL("cloned.text", &text);
  CHECK(text.isString());
  const StringTaint& taint = JS_GetStringTaint(text.toString());
  CHECK(taint.hasTaint());
  CHECK(strcmp(taint.begin()->flow().source().name(), "four") == 0);
  CHECK_EQUAL(taint.begin()->begin(), 2u);
  return true;
}

// Clones |all| to |cloned|, and moves what |code| lists.
bool clone(const char* code) {
  JS::RootedValue all(cx);
  JS::RootedValue moved(cx);
  EVAL("all", &all);
  EVAL(code, &moved);
  JSAutoStructuredCloneBuffer buffer(JS::StructuredCloneScope::SameProcess,
                                     nullptr, nullptr);
  CHECK(buffer.write(cx, all, moved, JS::CloneDataPolicy()));
  JS::RootedValue cloned(cx);
  CHECK(buffer.read(cx, &cloned));
  return JS_SetProperty(cx, global, "cloned", cloned);
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_Clones)

// A plain copy asks the flags of both objects and not the table of the zone,
// since nearly every page has marked bytes somewhere.
BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_FlagOfPlainBytes) {
  for (const uint32_t length : {24u, 4000u}) {
    CHECK(makeArray("marked", length, {{4, 12, "one"}}));
    CHECK(makeArray("plain", length, {}));
    CHECK(hasEntry("marked"));
    CHECK(!hasEntry("plain"));
    EXEC(
        "var others = [plain.slice(), new Uint8Array(plain), plain.map(x => x),"
        "              Uint8Array.from(plain)];"
        "plain.set(others[0]); plain.copyWithin(2, 4, 8);"
        "others[0].set(marked.subarray(20));"
        "plain.set(others[1].subarray(0, 8), 8);");
    CHECK(!hasEntry("plain"));
    for (const char* other :
         {"others[1]", "others[2]", "others[3]", "plain.buffer"}) {
      CHECK(!hasEntry(other));
    }
    EXEC("plain.set(marked.subarray(4, 8), 1);");
    CHECK(hasEntry("plain"));
    CHECK(checkRanges("plain", "1-5 one"));
  }
  return true;
}

END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_FlagOfPlainBytes)

// Each view of a buffer has the flag, also one that was there before the taint
// or comes behind it. It stands in the place of the empty elements, so the
// engine must still know these as such when it moves the object.
BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_FlagOfEachView) {
  CHECK(makeArray("plain", 100, {}));
  CHECK(makeArray("marked", 24, {{4, 12, "one"}}));
  EXEC(
      "var views = [new Uint8Array(plain.buffer, 8),"
      "             new Uint16Array(plain.buffer, 0, 4)];");
  CHECK(!hasEntry("plain") && !hasEntry("views[0]"));
  EXEC("views[0].set(marked); views.push(plain.subarray(50));");
  for (const char* view : {"plain", "views[0]", "views[1]", "views[2]"}) {
    CHECK(hasEntry(view));
  }
  CHECK(checkRanges("plain", "12-20 one"));

  // An array without a buffer object, which then gets one.
  CHECK(!view("marked")->hasBuffer());
  EXEC("var later = new Uint8Array(marked.buffer, 4, 8);");
  CHECK(view("marked")->hasBuffer());
  CHECK(hasEntry("marked") && hasEntry("later"));
  CHECK(checkRanges("later", "0-8 one"));

  for (const JS::GCOptions options :
       {JS::GCOptions::Normal, JS::GCOptions::Shrink}) {
    cx->runtime()->gc.minorGC(JS::GCReason::API);
    JS::PrepareForFullGC(cx);
    JS::NonIncrementalGC(cx, options, JS::GCReason::API);
    for (const char* name : {"plain", "marked", "later", "views[2]"}) {
      CHECK(hasEntry(name));
      CHECK(!view(name)->hasDynamicElements());
      CHECK(view(name)->hasEmptyElements());
    }
    CHECK(checkRanges("plain", "12-20 one"));
    CHECK(checkRanges("later", "0-8 one"));
  }
  EXEC(
      "if (marked.map(x => x).length !== 24 || marked.indexOf(98) !== 1 ||"
      "    Object.keys(marked).length !== 24 || Object.isFrozen(marked))"
      "  throw 'wrong';");
  return true;
}

END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_FlagOfEachView)

// Views that compiled code makes behind the taint, and what becomes of the flag
// when a buffer goes away or gets another place.
BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_FlagOfViewsInLoops) {
  CHECK(makeArray("marked", 100, {{0, 100, "one"}}));
  EXEC(
      "function make(whole, i) {"
      "  switch (i & 3) {"
      "    case 0: return new Uint8Array(whole.buffer, i & 31, 16);"
      "    case 1: return whole.subarray(i & 31, 50);"
      "    case 2: return new Uint8Array(whole.buffer.slice(i & 31));"
      "    default: return new Uint8Array(whole);"
      "  }"
      "}"
      "function copies(whole, rounds) {"
      "  const last = [];"
      "  for (let i = 0; i < rounds; i++) {"
      "    const view = make(whole, i), copy = new Uint8Array(100);"
      "    copy.set(view, 0);"
      "    last[i & 7] = {view, copy};"
      "  }"
      "  return last;"
      "}"
      "var plain = Uint8Array.from(marked);"
      "var ofPlain = copies(plain, 20000), ofMarked = copies(marked, 20000);");
  for (int i = 0; i < 8; i++) {
    const std::string at = "[" + std::to_string(i) + "]";
    CHECK(hasEntry(("ofMarked" + at + ".view").c_str()));
    CHECK(hasEntry(("ofMarked" + at + ".copy").c_str()));
    CHECK(checkRanges(("ofMarked" + at + ".copy.subarray(0, 16)").c_str(),
                      "0-16 one"));
    CHECK(!hasEntry(("ofPlain" + at + ".view").c_str()));
    CHECK(!hasEntry(("ofPlain" + at + ".copy").c_str()));
  }

  EXEC("var old = marked, moved = marked.buffer.transfer(200);");
  CHECK(hasEntry("moved") && hasEntry("new Uint8Array(moved, 50)"));
  CHECK(checkRanges("moved", "0-100 one"));
  EXEC("if (old.length !== 0) throw 'not detached';");
  EXEC("var wrong; try { plain.set(old); } catch (e) { wrong = e; }");
  CHECK(!hasEntry("plain"));

  EXEC(
      "var resizable = new ArrayBuffer(10, {maxByteLength: 200});"
      "var tracking = new Uint8Array(resizable);"
      "tracking.set(new Uint8Array(moved, 0, 10)); resizable.resize(150);");
  CHECK(hasEntry("tracking"));
  CHECK(checkRanges("tracking", "0-10 one"));
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_FlagOfViewsInLoops)

// A short array has no buffer yet and keeps the hash of its known bytes itself,
// in the place that tells whether its length is pinned.
BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_KnownBytesOfShortArrays) {
  CHECK(makeArray("a", 24, {}));
  const uint32_t entries = cx->zone()->bufferTaint().count();
  CHECK(!isKnown("a"));
  CHECK(noteKnown("a"));
  CHECK(isKnown("a"));
  CHECK(!view("a")->hasBuffer());
  CHECK(!hasEntry("a"));
  CHECK_EQUAL(cx->zone()->bufferTaint().count(), entries);

  JS::RootedObject a(cx, view("a"));
  for (const bool pin : {true, false, true}) {
    CHECK(JS::PinArrayBufferOrViewLength(a, pin));
    CHECK(!JS::PinArrayBufferOrViewLength(a, pin));
    CHECK_EQUAL(view("a")->isLengthPinned(), pin);
    CHECK(isKnown("a"));
  }
  // The engine's own code looks at that place too.
  EXEC(
      "if (a.map(x => x).length !== 24 || a.indexOf(98) !== 1 ||"
      "    a.toSorted().length !== 24 || a.byteOffset !== 0) throw 'wrong';");
  EXEC("var before = a[3]; a[3] = 0;");
  CHECK(!isKnown("a"));
  EXEC("a[3] = before;");
  CHECK(isKnown("a"));

  // Taint beside it, and then a buffer, which knows both.
  CHECK(taint(a, 24, {{4, 12, "one"}}));
  CHECK(isKnown("a"));
  EXEC("a.buffer;");
  CHECK(view("a")->hasBuffer());
  CHECK(view("a")->isLengthPinned());
  CHECK(isKnown("a"));
  CHECK(checkRanges("a", "4-12 one"));
  CHECK(JS::PinArrayBufferOrViewLength(a, false));

  // Bytes that the page changed before are not known behind it.
  CHECK(makeArray("changed", 24, {}));
  CHECK(noteKnown("changed"));
  EXEC("changed[0] = 0; changed.buffer;");
  CHECK(!isKnown("changed"));
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_KnownBytesOfShortArrays)

// A DataView is a plain object beside its bytes, so it can have elements of its
// own, which must outlive a mark on the buffer. A typed array never has any.
BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_ElementsOfADataView) {
  EXEC(
      "function own(object) {"
      "  for (let i = 0; i < 20; i++) object[i] = 'text ' + i;"
      "  object.name = 'a name';"
      "  return object;"
      "}"
      "function check(object) {"
      "  for (let i = 0; i < 20; i++)"
      "    if (object[i] !== 'text ' + i) throw 'lost ' + i;"
      "  if (object.name !== 'a name' || Object.keys(object).length !== 21)"
      "    throw 'lost a name';"
      "}"
      "class View extends DataView {}");
  for (const uint32_t length : {24u, 4000u}) {
    CHECK(makeArray("a", length, {}));
    CHECK(makeArray("marked", 24, {{4, 12, "one"}}));
    EXEC(
        "var before = [own(new DataView(a.buffer)), own(new View(a.buffer, 4)),"
        "              Object.freeze(own(new DataView(a.buffer)))];"
        "a.set(marked);"
        "var after = [own(new DataView(a.buffer)), own(new View(a.buffer, 4))];"
        "a.set(marked, 0);");
    for (const JS::GCOptions options :
         {JS::GCOptions::Normal, JS::GCOptions::Shrink}) {
      EXEC("[...before, ...after].forEach(check);");
      CHECK(checkRanges("before[0]", "4-12 one"));
      CHECK(checkRanges("after[1]", "0-8 one"));
      cx->runtime()->gc.minorGC(JS::GCReason::API);
      JS::PrepareForFullGC(cx);
      JS::NonIncrementalGC(cx, options, JS::GCReason::API);
    }
    EXEC(
        "[...before, ...after].forEach(check);"
        "after[0][20] = 'one more';"
        "if (after[0][20] !== 'one more' || !Object.isFrozen(before[2]))"
        "  throw 'wrong';");
  }

  // What the page gives a typed array under a number is a byte or nothing, and
  // other names are no elements.
  EXEC(
      "class Bytes extends Uint8Array {}"
      "var mine = new Bytes(24); mine.name = 'a name'; mine[30] = 1;"
      "mine['-0'] = 1; mine['1.5'] = 1; mine.set(marked);"
      "Object.preventExtensions(mine); mine.set(marked);"
      "var none = Object.freeze(new Uint8Array(marked.buffer, 0, 0));"
      "if (mine.name !== 'a name' || Object.keys(mine).length !== 25 ||"
      "    Object.isExtensible(mine) || !Object.isFrozen(none))"
      "  throw 'wrong';");
  CHECK(hasEntry("mine") && hasEntry("none"));
  CHECK(checkRanges("mine", "4-12 one"));
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_ElementsOfADataView)

// The zone counts what the table keeps for a buffer, so that it collects dead
// ones in time, and takes it off again when the buffer goes away.
BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_CountedMemory) {
  AutoLeaveZeal leave(cx);
  constexpr uint32_t kLength = 1000;
  constexpr uint32_t kBuffers = 100;
  // What each entry takes at least beside the copy of its bytes.
  constexpr size_t kLeast = 800;
  const auto counted = [this] { return cx->zone()->mallocHeapSize.bytes(); };
  const auto collect = [this] {
    JS_GC(cx);
    cx->runtime()->gc.waitBackgroundSweepEnd();
    cx->runtime()->gc.waitBackgroundFreeEnd();
  };

  // The same buffers without taint and with it.
  size_t bytes[2];
  for (const bool hasTaint : {false, true}) {
    collect();
    const size_t before = counted();
    JS::RootedVector<JSObject*> arrays(cx);
    for (uint32_t i = 0; i < kBuffers; i++) {
      JS::RootedObject array(cx, JS_NewUint8Array(cx, kLength));
      CHECK(array && arrays.append(array));
      if (hasTaint) {
        CHECK(taint(array, kLength, {{0, kLength, "one"}}));
      }
    }
    bytes[hasTaint] = counted() - before;
  }
  if (bytes[true] < bytes[false] + kBuffers * (kLength + kLeast)) {
    fprintf(stderr, "%zu bytes with taint, %zu without\n", bytes[true],
            bytes[false]);
    CHECK(false);
  }

  // Other taint and none take the place of the first one.
  JS::RootedObject array(cx, JS_NewUint8Array(cx, kLength));
  CHECK(array);
  const size_t plain = counted();
  CHECK(taint(array, kLength, {{0, kLength, "one"}}));
  const size_t one = counted();
  CHECK(one > plain);
  for (int i = 0; i < 10; i++) {
    CHECK(taint(array, kLength, {{0, kLength, "one"}}));
    CHECK_EQUAL(counted(), one);
  }
  CHECK(taint(array, kLength, {}));
  CHECK(counted() < one - kLength);

  array = nullptr;
  collect();
  CHECK(cx->zone()->bufferTaint().empty());
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_CountedMemory)

// A message from outside is an input as a whole, also its bytes. A large one
// gets no copy of them, and the hash of a block tells whether the page changed
// it.
BEGIN_FIXTURE_TEST(BufferTaintTest, testBufferTaint_Messages) {
  AutoLeaveZeal leave(cx);
  JS::RootedValue value(cx);
  constexpr uint32_t kLarge = 200 * 1024;
  CHECK(makeArray("a", kLarge, {}));
  EXEC("a.buffer;");
  const size_t before = cx->zone()->mallocHeapSize.bytes();
  CHECK(receive("a"));
  // Four bytes for each of 800 blocks, and the entry.
  CHECK(cx->zone()->mallocHeapSize.bytes() - before < 10000);
  CHECK(checkRanges("a", "0-204800 message"));
  CHECK(receive("a"));
  CHECK(cx->zone()->mallocHeapSize.bytes() - before < 10000);
  CHECK(checkRanges("a", "0-204800 message"));
  CHECK(stepsOf("a", 2));
  CHECK(checkRanges("a.subarray(1000, 1010)", "0-10 message"));
  CHECK(checkRanges("a.slice(5)", "0-204795 message"));
  EXEC("a[1000] = 0;");
  CHECK(checkRanges("a", "0-768 message, 1024-204800 message, changed"));
  // Nobody takes the changed bytes for those of the message later.
  CHECK(noteKnown("a"));
  CHECK(checkRanges("a", "0-768 message, 1024-204800 message, changed"));
  EXEC("a.set(new Uint8Array(100), 2000); var moved = a.buffer.transfer();");
  CHECK(checkRanges("moved",
                    "0-768 message, 1024-1792 message, 2304-204800 message, "
                    "changed"));

  // A copy within a message, as of one who takes the first bytes off it.
  for (const uint32_t length : {4096u, 4097u, 8192u}) {
    CHECK(makeArray("packet", length, {}));
    CHECK(receive("packet"));
    EXEC("packet.copyWithin(0, 100);");
    CHECK(checkRanges("packet.subarray(0, 3800)", "0-3800 message"));
    EXEC("packet.set(packet.subarray(0, 1000), 700);");
    CHECK(checkRanges("packet.subarray(700, 1700)", "0-1000 message"));
  }
  // Bytes of the page that a copy surrounds with equal ones get no taint.
  EXEC("var zeros = new Uint8Array(8192);");
  CHECK(receive("zeros"));
  EXEC("zeros.fill(9, 4200, 4300); zeros.copyWithin(3000, 4096, 7000);");
  CHECK(checkRanges("zeros.subarray(3104, 3204)", ""));
  CHECK(checkRanges("zeros.subarray(3256, 5904)", "0-2648 message"));

  // The parts of a message in a larger array have no copy of their bytes.
  CHECK(makeArray("piece", kLarge, {}));
  EXEC("var joined = new Uint8Array(20 * piece.length);");
  CHECK(receive("piece"));
  const size_t beforeJoin = cx->zone()->mallocHeapSize.bytes();
  EXEC("for (let i = 0; i < 20; i++) joined.set(piece, i * piece.length);");
  CHECK(cx->zone()->mallocHeapSize.bytes() - beforeJoin < 200000);
  CHECK(checkRanges("joined", "0-4096000 message"));
  EXEC("joined.set(new Uint8Array(10), 1000000);");
  CHECK(checkRanges("joined.subarray(999000, 1002000)",
                    "0-936 message, 1192-3000 message, changed"));
  CHECK(checkRanges("joined.subarray(4000000)", "0-96000 message"));

  // Neither has a clone, as a worker gets one.
  EXEC("piece[5] = 0;");
  const size_t beforeClone = cx->zone()->mallocHeapSize.bytes();
  EVAL("piece", &value);
  JSAutoStructuredCloneBuffer buffer(JS::StructuredCloneScope::DifferentProcess,
                                     nullptr, nullptr);
  CHECK(buffer.write(cx, value));
  CHECK(buffer.read(cx, &value));
  CHECK(JS_SetProperty(cx, global, "copy", value));
  buffer.clear();
  CHECK(cx->zone()->mallocHeapSize.bytes() - beforeClone < kLarge + 20000);
  CHECK(checkRanges("copy", "256-204800 message"));

#ifdef JS_64BIT
  // At the end of the largest buffer that is known, with a last block that is
  // shorter than the others. Nobody writes to the rest, so it takes no memory.
  EXEC("var far = new Uint8Array(2 ** 32 - 50);");
  EXEC("far.set(piece.subarray(0, 5000), far.length - 5000);");
  CHECK(checkRanges("far.subarray(far.length - 200)", "0-200 message"));
  EXEC("far = null;");
#endif

  // All bytes of a message are an input, also those that changed since an
  // earlier one.
  CHECK(makeArray("again", kLarge, {}));
  CHECK(receive("again"));
  EXEC("again[1000] ^= 1;");
  CHECK(receive("again"));
  CHECK(checkRanges("again",
                    "0-768 message, 768-1024 message, 1024-204800 message"));

  // A short one knows each byte, and one with taint keeps it.
  CHECK(makeArray("b", 24, {}));
  CHECK(receive("b"));
  EXEC("b[10] = 0;");
  CHECK(checkRanges("b", "0-10 message, 11-24 message, changed"));
  CHECK(makeArray("c", kLarge, {{4, 12, "one"}}));
  CHECK(receive("c"));
  CHECK(checkRanges("c", "0-4 message, 4-12 one, 12-204800 message"));

  // Each buffer once, however many objects show it, and all others.
  CHECK(makeArray("d", 5000, {}));
  EXEC(
      "var nested = {list: [d, d.buffer, new DataView(d.buffer)],"
      "              map: new Map([[1, d.subarray(4)]]), none: [],"
      "              empty: new Uint8Array(0), large: new Uint8Array(1 << 20),"
      "              larger: new Uint8Array((1 << 20) + 1)};");
  CHECK(receive("nested"));
  CHECK(stepsOf("d", 1));
  CHECK(checkRanges("nested.empty", ""));
  CHECK(checkRanges("nested.large", "0-1048576 message"));
  CHECK(checkRanges("nested.larger", ""));
  return true;
}

// Whether the flow of the first taint in |code| has so many steps.
bool stepsOf(const char* code, uint32_t wanted) {
  JS::RootedValue value(cx);
  EVAL(code, &value);
  JS::AutoCheckCannotGC nogc;
  bool changed;
  const SafeStringTaint taint =
      JS::GetTaintOfBytes(&value.toObject(), &changed, nogc);
  CHECK(taint.hasTaint() && !changed);
  uint32_t steps = 0;
  for ([[maybe_unused]] TaintNode& node : taint.begin()->flow()) {
    steps++;
  }
  CHECK_EQUAL(steps, wanted);
  return true;
}

bool receive(const char* name) {
  JS::RootedValue value(cx);
  CHECK(JS_GetProperty(cx, global, name, &value));
  TaintOperation operation("message");
  operation.setSource();
  JS_MarkTaintSource(cx, &value, operation);
  return true;
}
END_FIXTURE_TEST(BufferTaintTest, testBufferTaint_Messages)
