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

  // All of them live.
  JS::RootedVector<JSObject*> arrays(cx);
  for (uint32_t i = 0; i <= kMost; i++) {
    JSObject* array = JS_NewUint8Array(cx, 24);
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

  // A copy of all bytes that are known is known too.
  EXEC("var clean = new Uint8Array(50).fill(97);");
  CHECK(noteKnown("clean"));
  CHECK(isKnown("clean.slice()"));
  CHECK(isKnown("clean.slice(3, 9)"));
  CHECK(!isKnown("changed(new Uint8Array(60), to => to.set(clean))"));
  EXEC("clean[1] = 0;");
  CHECK(!isKnown("clean.slice()"));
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
