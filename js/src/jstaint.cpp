/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 */
#include "jstaint.h"

#include "mozilla/FloatingPoint.h"
#include "mozilla/Sprintf.h"
#include "mozilla/Utf8.h"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <locale>
#include <sstream>
#include <string>
#include <utility>

#include "jsapi.h"

#include "builtin/Number.h"
#include "gc/GC.h"
#include "gc/PublicIterators.h"
#include "jit/BaselineFrame.h"
#include "js/Array.h"
#include "js/CharacterEncoding.h"
#include "js/ErrorReport.h"
#include "js/Exception.h"
#include "js/friend/TaintInputReport.h"
#include "js/UniquePtr.h"
#include "util/GetPidProvider.h"  // getpid()
#include "vm/ErrorObject.h"
#include "vm/FrameIter.h"
#include "vm/InputObject.h"
#include "vm/JSAtomUtils.h"
#include "vm/JSContext.h"
#include "vm/JSFunction.h"
#include "vm/JSONPrinter.h"
#include "vm/Opcodes.h"
#include "vm/PlainObject.h"
#include "vm/Realm.h"
#include "vm/Runtime.h"
#include "vm/StringType.h"
#include "wasm/WasmInstance.h"

#include "jit/JSJitFrameIter-inl.h"
#include "vm/JSAtomUtils-inl.h"

using namespace JS;

// Foxhound: string arguments are truncated when recorded into a taint operation,
// which IsCutTaintArgument tells. A consumer that splices
// recorded operands back together is unsound at those positions: a cut inside a
// start tag leaves markup open that the real value closed.
// --enable-taint-full-args lifts the limit for crawls that need faithful
// operands; it is off by default because it grows every recorded flow.
#ifdef TAINT_FULL_ARGS
const size_t max_length = SIZE_MAX;
#else
const size_t max_length = 128;
#endif

static std::u16string utf8ToUtf16(const char* str) {
  size_t len = strlen(str);
  std::u16string res(len + 1, u'\0');
  res.resize(mozilla::ConvertUtf8toUtf16(mozilla::Span(str, len),
                                         mozilla::Span(res.data(), res.size())));
  return res;
}

// Copies at most |limit| characters. When there are more, a null character
// stands behind them as the mark of a cut argument (IsCutTaintArgument). Copies
// of a flow keep it, and a reader of the text stops before it. Taint arguments
// are best effort and their callers go on after them, so neither this nor the
// linearization before it may report an out-of-memory error, which would stay
// pending.
static std::u16string CopyArgChars(const JSLinearString* str, size_t limit) {
  const size_t length = std::min(str->length(), limit);
  std::u16string result(length + (str->length() > limit ? 1 : 0), u'\0');
  JS::AutoCheckCannotGC nogc;
  if (str->hasLatin1Chars()) {
    std::copy_n(str->latin1Chars(nogc), length, result.begin());
  } else {
    std::copy_n(str->twoByteChars(nogc), length, result.begin());
  }
  return result;
}

bool JS::IsCutTaintArgument(const std::u16string& arg) {
  return !arg.empty() && arg.length() - 1 == max_length && arg.back() == u'\0';
}

std::u16string JS::taintarg_char(JSContext* cx, const char16_t ch) {
  return std::u16string(1, ch);
}

std::u16string JS::taintarg(JSContext* cx, const char16_t* str) {
  return std::u16string(str);
}

std::u16string JS::taintarg_full(JSContext* cx, HandleString str) {
  if (!str) {
    return std::u16string();
  }
  JSLinearString* linear = str->ensureLinear(nullptr);
  if (!linear) {
    return std::u16string();
  }
  return CopyArgChars(linear, SIZE_MAX);
}

std::u16string JS::taintarg(JSContext* cx, HandleString str) {
  if (!str) {
    return std::u16string();
  }
  JSLinearString* linear = str->ensureLinear(nullptr);
  if (!linear) {
    return std::u16string();
  }
  return CopyArgChars(linear, max_length);
}

std::u16string JS::taintarg_jsstring(JSContext* cx,
                                     const JSLinearString* const& str) {
  if (!str) {
    return std::u16string();
  }
  return CopyArgChars(str, max_length);
}

std::u16string JS::taintarg_jsstring(JSContext* cx, JSString* const& str) {
  if (!str) {
    return std::u16string();
  }
  JSLinearString* linear = str->ensureLinear(nullptr);
  return taintarg_jsstring(cx, linear);
}

std::u16string JS::taintarg_jsstring_full(JSContext* cx, JSString* const& str) {
  if (!str) {
    return std::u16string();
  }
  JSLinearString* linear = str->ensureLinear(nullptr);
  if (!linear) {
    return std::u16string();
  }
  return CopyArgChars(linear, SIZE_MAX);
}

// A taint argument that cannot be converted is left empty: its error, an
// out-of-memory error or an exception of a page's toString, would otherwise
// stay pending after an operation that went on.
static JSString* ArgToStringOrClear(JSContext* cx, HandleValue val) {
  JSString* str = ToString(cx, val);
  if (!str) {
    cx->clearPendingException();
  }
  return str;
}

std::u16string JS::taintarg(JSContext* cx, HandleObject obj) {
  RootedValue val(cx, ObjectValue(*obj));
  RootedString str(cx, ArgToStringOrClear(cx, val));
  if (!str) return std::u16string();
  return taintarg(cx, str);
}

std::u16string JS::taintarg(JSContext* cx, HandleValue val, bool fullArgs) {
  RootedString str(cx, ArgToStringOrClear(cx, val));
  if (!str) return std::u16string();
  return fullArgs ? taintarg_full(cx, str) : taintarg(cx, str);
}

std::u16string JS::taintarg(JSContext* cx, int32_t num) {
  std::string digits = std::to_string(num);
  return std::u16string(digits.begin(), digits.end());
}

std::vector<std::u16string> JS::taintargs(JSContext* cx, HandleValue val,
                                          bool fullArgs) {
  std::vector<std::u16string> args;
  bool isArray;

  // As for ArgToStringOrClear, a failure leaves the argument out.
  if (!IsArrayObject(cx, val, &isArray)) {
    cx->clearPendingException();
    return args;
  }

  if (isArray) {
    RootedObject array(cx, &val.toObject());
    uint32_t length;
    if (!GetArrayLength(cx, array, &length)) {
      cx->clearPendingException();
      return args;
    }
    for (uint32_t i = 0; i < length; ++i) {
      RootedValue v(cx);
      if (!JS_GetElement(cx, array, i, &v)) {
        cx->clearPendingException();
        continue;
      }
      args.push_back(taintarg(cx, v, fullArgs));
    }
  } else {
    args.push_back(taintarg(cx, val));
  }
  return args;
}

std::vector<std::u16string> JS::taintargs(JSContext* cx, HandleString str1,
                                          HandleString str2) {
  std::vector<std::u16string> args;
  args.push_back(taintarg(cx, str1));
  args.push_back(taintarg(cx, str2));
  return args;
}

std::vector<std::u16string> JS::taintargs(JSContext* cx, HandleString arg) {
  std::vector<std::u16string> args;
  args.push_back(taintarg(cx, arg));
  return args;
}

std::vector<std::u16string> JS::taintargs_jsstring(JSContext* cx,
                                                   JSString* const& arg) {
  std::vector<std::u16string> args;
  args.push_back(taintarg_jsstring(cx, arg));
  return args;
}

std::vector<std::u16string> JS::taintargs_jsstring(JSContext* cx,
                                                   JSString* const& str1,
                                                   JSString* const& str2) {
  std::vector<std::u16string> args;
  args.push_back(taintarg_jsstring(cx, str1));
  args.push_back(taintarg_jsstring(cx, str2));
  return args;
}

std::vector<std::u16string> JS::taintargs_jsstring(
    JSContext* cx, const JSLinearString* const& str1,
    const JSLinearString* const& str2) {
  std::vector<std::u16string> args;
  args.push_back(taintarg_jsstring(cx, str1));
  args.push_back(taintarg_jsstring(cx, str2));
  return args;
}

std::string JS::convertDigestToHexString(const TaintMd5& digest) {
  std::stringstream ss;
  ss << std::hex;
  for (const auto& byte : digest) {
    ss << std::setw(2) << std::setfill('0') << static_cast<unsigned int>(byte);
  }
  return ss.str();
}

// The name of the function of WebAssembly that |iter| is at, as long as an
// argument can be. FrameIter::maybeFunctionDisplayAtom() would make an atom of it.
static std::u16string NameOfWasmFunction(const js::FrameIter& iter) {
  js::wasm::UTF8Bytes name;
  if (!iter.wasmInstance()->getFuncDisplayName(iter.wasmFuncIndex(), &name)) {
    return std::u16string();
  }
  // Each unit of UTF-16 comes from three bytes at most.
  size_t length = name.length();
  if (length / 3 > max_length) {
    length = max_length * 3;
  }
  std::u16string result(length + 1, u'\0');
  result.resize(
      mozilla::ConvertUtf8toUtf16(mozilla::Span(name.begin(), length), result));
  if (result.length() > max_length) {
    result.resize(max_length);
  }
  return result;
}

// FrameIter::maybeFunctionDisplayAtom() without the case of WebAssembly.
static JSAtom* NameOfScriptedFunction(const js::FrameIter& iter) {
  return iter.isFunctionFrame() ? iter.calleeTemplate()->fullDisplayAtom()
                                : nullptr;
}

namespace {

// What a TaintLocation says of a place in a script.
struct ScriptPlace {
  uint32_t line = 0;
  uint32_t pos = 0;
  uint32_t nextLine = 0;
  uint32_t nextPos = 0;
  uint32_t scriptStartLine = 0;
  uint32_t scriptStartColumn = 0;
  TaintMd5 hash{};
  std::u16string wasmFunction;

  ScriptPlace() = default;
  ScriptPlace(JSContext* cx, JSScript* script, jsbytecode* pc) {
    if (js::ScriptSource* ss = script->scriptSource()) {
      scriptStartLine = ss->startLine();
      scriptStartColumn = ss->startColumn().oneOriginValue();
      hash = ss->md5Checksum(cx);
    }
    auto known = cx->caches().sourcePlaceCache.Lookup({script, pc});
    if (!known) {
      JS::LimitedColumnNumberOneOrigin column, nextColumn;
      const uint32_t line = PCToLineNumber(script, pc, &column);
      const uint32_t nextLine =
          PCToNextLineNumber(script, pc, line, column, &nextColumn);
      known.Set(js::SourcePlace{script, pc, line, column.oneOriginValue(),
                                nextLine, nextColumn.oneOriginValue()});
    }
    line = known.Data().line;
    pos = known.Data().column;
    nextLine = known.Data().nextLine;
    nextPos = known.Data().nextColumn;
  }
  // Of a frame of wasm, which has no script.
  explicit ScriptPlace(const js::AllFramesIter& frame)
      : wasmFunction(NameOfWasmFunction(frame)) {
    JS::TaggedColumnNumberOneOrigin column;
    line = frame.computeLine(&column);
    pos = column.oneOriginValue();
  }

  TaintLocation toLocation(JSContext* cx, const char* filename,
                           JSString* function) const {
    std::u16string functionName = wasmFunction;
    if (function) {
      functionName = taintarg_jsstring(cx, function);
      if (IsCutTaintArgument(functionName)) {
        functionName.pop_back();
      }
    }
    return TaintLocation(utf8ToUtf16(filename), line, pos, nextLine, nextPos,
                         scriptStartLine, scriptStartColumn, hash,
                         std::move(functionName));
  }
};

}  // namespace

// Allocates nothing that the garbage collector manages.
TaintLocation JS::TaintLocationFromContext(JSContext* cx) {
  if (!cx) {
    return TaintLocation();
  }

  const char* filename = nullptr;
  ScriptPlace place;
  RootedString function(cx);

  // Foxhound: optimised code can move an operation out of a function that it
  // inlined, and then the frame is that of another function. So the place of
  // page code comes from the site alone.
  const JSContext::TaintSite* site = cx->taintSite;
  const bool hasPageSite = site && !site->script->selfHosted();

  for (js::AllFramesIter i(cx); !i.done(); ++i) {
    if (i.hasScript()) {
      function = NameOfScriptedFunction(i);
      // Get source
      JSScript* script = i.script();
      jsbytecode* bytecode = i.pc();
      if (hasPageSite) {
        bytecode = site->pc;
        if (site->script != script) {
          script = site->script;
          function = script->function() ? script->function()->fullDisplayAtom()
                                        : nullptr;
        }
      }
      filename = JS_GetScriptFilename(script);
      place = ScriptPlace(cx, script, bytecode);
    } else {
      filename = i.filename();
      place = ScriptPlace(i);
      function = nullptr;
    }

    // Keep going down the stack if the function is self hosted
    if ((filename != nullptr) && (strcmp(filename, "self-hosted") != 0)) {
      break;
    }
  }

  if (filename == nullptr) {
    return cx->getFallbackTaintLocation();
  }

  return place.toLocation(cx, filename, function);
}

TaintOperation JS::TaintOperationFromContext(JSContext* cx, const char* name,
                                             JS::HandleValue args,
                                             bool fullArgs) {
  return TaintOperation(name, TaintLocationFromContext(cx),
                        taintargs(cx, args, fullArgs));
}

TaintOperation JS::TaintOperationFromContext(JSContext* cx, const char* name,
                                             JS::HandleString arg) {
  return TaintOperation(name, TaintLocationFromContext(cx),
                        taintargs(cx, arg));
}

TaintOperation JS::TaintOperationOnText(JSContext* cx, const char* name,
                                        JS::HandleString text,
                                        const mozilla::Maybe<size_t>& length) {
  TaintOperation op = TaintOperationFromContext(cx, name, text);
  if (length) {
    op.setLengths(text->length(), *length);
  } else {
    op.setCut(0, text->length(), text->length());
  }
  return op;
}

TaintOperation JS::TaintOperationFromContext(JSContext* cx, const char* name,
                                             JS::HandleString arg1,
                                             JS::HandleString arg2) {
  return TaintOperation(name, TaintLocationFromContext(cx),
                        taintargs(cx, arg1, arg2));
}

TaintOperation JS::TaintOperationFromContextJSString(JSContext* cx,
                                                     const char* name,
                                                     JSString* const& arg) {
  return TaintOperation(name, TaintLocationFromContext(cx),
                        taintargs_jsstring(cx, arg));
}

TaintOperation JS::TaintOperationFromContextJSString(JSContext* cx,
                                                     const char* name,
                                                     JSString* const& arg1,
                                                     JSString* const& arg2) {
  return TaintOperation(name, TaintLocationFromContext(cx),
                        taintargs_jsstring(cx, arg1, arg2));
}

TaintOperation JS::TaintOperationFromContextJSString(
    JSContext* cx, const char* name,
    const JSLinearString* const& arg1, const JSLinearString* const& arg2) {
  return TaintOperation(name, TaintLocationFromContext(cx),
                        taintargs_jsstring(cx, arg1, arg2));
}

TaintOperation JS::TaintOperationConcat(JSContext* cx, const char* name,
                                        JS::HandleString arg1,
                                        JS::HandleString arg2) {
  std::vector<std::u16string> args = taintargs(cx, arg1, arg2);
  std::u16string whichStringsAreTainted = u"tainted:";
  if (arg1->isTainted()) {
    whichStringsAreTainted.append(u"L");
  }
  if (arg2->isTainted()) {
    whichStringsAreTainted.append(u"R");
  }
  args.push_back(whichStringsAreTainted);
  return TaintOperation(name, TaintLocationFromContext(cx), args);
}

TaintOperation JS::TaintOperationConcat(JSContext* cx, const char* name,
                                        JSString* const& arg1,
                                        JSString* const& arg2) {
  std::vector<std::u16string> args = taintargs_jsstring(cx, arg1, arg2);
  std::u16string whichStringsAreTainted = u"tainted:";
  if (arg1->isTainted()) {
    whichStringsAreTainted.append(u"L");
  }
  if (arg2->isTainted()) {
    whichStringsAreTainted.append(u"R");
  }
  args.push_back(whichStringsAreTainted);
  return TaintOperation(name, TaintLocationFromContext(cx), args);
}

TaintOperation JS::TaintOperationConcatWithSide(const TaintOperation& op,
                                               const char16_t* side) {
  std::vector<std::u16string> args = op.arguments();
  MOZ_ASSERT(!args.empty(), "a concat operation always records an order marker");
  if (!args.empty()) {
    args.back().append(u":").append(side);
  }
  TaintOperation ofSide(op.name(), op.location(), std::move(args));
  ofSide.takeNumberOf(op);
  return ofSide;
}

TaintOperation JS::TaintOperationFromContext(JSContext* cx, const char* name) {
  return TaintOperation(name, TaintLocationFromContext(cx));
}

static bool HasTaintedStringArgument(const CallArgs& args) {
  for (unsigned i = 0; i < args.length(); i++) {
    if (args[i].isString() && args[i].toString()->isTainted()) {
      return true;
    }
  }
  return false;
}

// Runs on every call into script, so it allocates nothing when no argument is
// tainted, and otherwise neither delazifies the callee nor reports an error.
void JS::MarkTaintedFunctionArguments(JSContext* cx, JSFunction* function,
                                      const CallArgs& args) {
  if (!function || !HasTaintedStringArgument(args)) {
    return;
  }

  RootedString name(cx, function->maybePartialDisplayAtom());
  if (!name) {
    name = cx->names().empty_;
  }

  std::u16string sourceinfo(u"unknown");
  if (function->isInterpreted() && function->hasBaseScript()) {
    BaseScript* script = function->baseScript();
    js::ScriptSource* source = script->scriptSource();
    if (source && source->filename()) {
      sourceinfo = utf8ToUtf16(source->filename()) + u":" +
                   utf8ToUtf16(std::to_string(script->lineno()).c_str());
    }
  }

  TaintLocation location = TaintLocationFromContext(cx);
  for (unsigned i = 0; i < args.length(); i++) {
    if (args[i].isString()) {
      RootedString arg(cx, args[i].toString());
      if (arg->isTainted()) {
        // Foxhound: build the operation first, it can GC and move arg.
        TaintOperation op("function", location,
                          {taintarg(cx, name), sourceinfo, taintarg(cx, i),
                           taintarg(cx, args.length())});
        op.leaveText(arg->taint().numberOfLastStep());
        arg->taint().extend(std::move(op));
      }
    }
  }
}

#if defined(JS_JITSPEW)
void JS::MaybeSpewStringTaint(JSContext* cx, JSString* str,
                              HandleValue location) {
  // Use the standard spew framework to create a single spew file
  AutoStructuredSpewer spew(cx, SpewChannel::TaintFlowSpewer,
                            cx->currentScript());
  if (spew) {
    // Dump the string and taint flow itself
    PrintJsonTaint(cx, str, location, *spew);
    spew->flush();
  }
}
#endif

#if defined(JS_TAINTSPEW)

// Choose a sensible default directory.
//
// The preference here is to use the current working directory,
// except on Android.
#  ifndef DEFAULT_TAINT_DIRECTORY
#    if defined(_WIN32)
#      define DEFAULT_TAINT_DIRECTORY "."
#    elif defined(__ANDROID__)
#      define DEFAULT_TAINT_DIRECTORY "/sdcard/Download"
#    else
#      define DEFAULT_TAINT_DIRECTORY "."
#    endif
#  endif

void JS::WriteTaintToFile(JSContext* cx, JSString* str, HandleValue location) {
  // Don't use the standard spewer here, as we can't easily set the filename
  static int counter = 0;

  char filename[2048] = {0};
  if (getenv("TAINT_FILE")) {
    SprintfLiteral(filename, "%s", getenv("TAINT_FILE"));
  } else {
    SprintfLiteral(filename, "%s/taint_output", DEFAULT_TAINT_DIRECTORY);
  }

  char suffix_path[2048] = {0};
  SprintfLiteral(suffix_path, "%s.%d.%u.json", filename, getpid(), counter++);

  Fprinter output;
  if (!output.init(suffix_path)) {
    SEprinter p;
    p.put("Error opening taint output file: ");
    p.put(suffix_path);
    p.put("\n");
    p.flush();
    return;
  }

  JSONPrinter json(output);
  json.beginObject();
  PrintJsonTaint(cx, str, location, json);
  json.endObject();

  output.flush();
  output.finish();
}
#endif

#if defined(JS_JITSPEW) || defined(JS_TAINTSPEW)
void JS::PrintJsonObject(JSContext* cx, JSObject* obj, js::JSONPrinter& json) {
  // This code is adapted from JSObject::dumpFields, which was too verbose for
  // our needs
  if (obj && obj->is<NativeObject>()) {
    const auto* nobj = &obj->as<NativeObject>();

    if (PropMap* map = nobj->shape()->propMap()) {
      Vector<PropMap*, 8, SystemAllocPolicy> maps;
      while (true) {
        if (!maps.append(map)) {
          json.property("error", "*oom in JSObject::dumpFields*");
          break;
        }
        if (!map->hasPrevious()) {
          break;
        }
        map = map->asLinked()->previous();
      }

      for (size_t i = maps.length(); i > 0; i--) {
        size_t index = i - 1;
        PropMap* map = maps[index];
        uint32_t len = (index == 0) ? obj->shape()->asNative().propMapLength()
                                    : PropMap::Capacity;
        for (uint32_t j = 0; j < len; j++) {
          if (!map->hasKey(j)) {
            MOZ_ASSERT(map->isDictionary());
            continue;
          }

          JS::UniqueChars propChars = map->getPropertyNameAt(j);
          if (!propChars) {
            json.property("error", "*oom in PropMap::getPropertyNameAt*");
            continue;
          }

          PropertyInfoWithKey prop = map->getPropertyInfoWithKey(j);
          if (prop.isDataProperty()) {
            const Value& val = nobj->getSlot(prop.slot());
            if (val.isDouble()) {
              double d = val.toDouble();
              // JSONPrinter::floatProperty appears to ignore the precision
              // argument
              json.floatProperty(propChars.get(), d, 10);
            } else if (val.isString()) {
              JSString* str = val.toString();
              JSLinearString* linear = str->ensureLinear(cx);
              if (linear) {
                json.property(propChars.get(), linear);
              } else {
                json.property(propChars.get(), "Non-linear String!");
              }
            }
          }
        }
      }
    }
  }
}

void JS::PrintJsonTaint(JSContext* cx, JSString* str, HandleValue location,
                        js::JSONPrinter& json) {
  if (!str || !str->taint()) {
    return;
  }

  // Dump additional information from the taintreport
  if (location.isObject()) {
    PrintJsonObject(cx, &location.toObject(), json);
  }

  JSLinearString* linear = str->ensureLinear(cx);
  if (linear) {
    json.property("string", linear);
  } else {
    json.property("string", "Non-linear String!");
  }

  json.beginListProperty("taint");
  for (const TaintRange& range : str->taint()) {
    json.beginObject();
    json.property("begin", range.begin());
    json.property("end", range.end());

    json.beginListProperty("flow");
    for (TaintNode& node : range.flow()) {
      const TaintOperation& op = node.operation();
      json.beginObject();
      json.property("operation", op.name());
      json.boolProperty("source", op.isSource());
      json.boolProperty("repeats", node.repeats());
      json.boolProperty("gap", node.isAfterGap());

      const TaintLocation& loc = op.location();
      json.beginObjectProperty("location");
      json.property("filename", loc.filename().c_str(), loc.filename().size());
      json.property("line", loc.line());
      json.property("pos", loc.pos());
      json.property("next_line", loc.next_line());
      json.property("next_pos", loc.next_pos());
      json.property("scriptline", loc.scriptStartLine());
      if (loc.scriptStartColumn() > 1) {
        json.property("scriptcolumn", loc.scriptStartColumn());
      }
      json.property("scripthash",
                    JS::convertDigestToHexString(loc.scriptHash()).c_str());
      json.endObject();  // Location

      json.beginListProperty("arguments");
      for (auto& arg : op.arguments()) {
        json.string(arg.c_str(), arg.size() - (IsCutTaintArgument(arg) ? 1 : 0));
      }
      json.endList();

      json.endObject();  // Operation
    }
    json.endList();    // flow
    json.endObject();  // range
  }
  json.endList();
}
#endif

void JS::MaybeSpewMessage(JSContext* cx, JSString* str) {
  // First print message to stderr
  js::SEprinter p;
  p.put("!!! foxhound() called with message: ");
  p.putString(cx, str);
  p.put("\n");
  p.flush();

#ifdef JS_STRUCTURED_SPEW
  // Spew to file if enabled
  AutoStructuredSpewer spew(cx, SpewChannel::TaintFlowSpewer,
                            cx->currentScript());
  if (spew) {
    JSLinearString* linear = str->ensureLinear(cx);
    if (linear) {
      spew->property("foxhound", linear);
    } else {
      spew->property("foxhound", "Non-linear String!");
    }
  }
#endif
}

// Print a warning message to stdout and the JS console
void JS::TaintFoxReport(JSContext* cx, const char* msg) {
  JS_ReportWarningUTF8(cx, "%s", msg);
}

void JS::StripTaintHiddenFromSinks(StringTaint& taint) {
  if (!HasRangeHiddenFromSinks(taint)) {
    return;
  }
  SafeStringTaint kept;
  for (const TaintRange& range : taint) {
    if (!IsHiddenFromSinks(range)) {
      kept.append(range);
    }
  }
  taint = std::move(kept);
}

// Debugger.Object.executeInGlobal names its script "debugger eval code", and
// an eval or Function inside it is named after it, "debugger eval code line 3
// > eval". A page cannot give its scripts such a file name.
static bool IsIntroducedByDebugger(js::ScriptSource* ss) {
  if (!ss) {
    return false;
  }
  if (ss->hasIntroductionType() &&
      strcmp(ss->introductionType(), "debugger eval") == 0) {
    return true;
  }
  const char* introducer = ss->introducerFilename();
  static const char kDebuggerEval[] = "debugger eval code";
  return introducer &&
         strncmp(introducer, kDebuggerEval, sizeof(kDebuggerEval) - 1) == 0;
}

bool js::ReadSiteOfFrame(AllFramesIter& frame, JS::InputReadSite* site) {
  const char* filename = frame.hasScript()
                             ? JS_GetScriptFilename(frame.script())
                             : frame.filename();
  // The same frame TaintLocationFromContext records.
  if (!filename || strcmp(filename, "self-hosted") == 0) {
    return false;
  }
  site->filename = filename;
  site->realm = frame.realm();
  if (!frame.hasScript()) {
    JS::TaggedColumnNumberOneOrigin column;
    site->sourceId = 0;
    site->sourceStart = frame.computeLine(&column);
    site->pcOffset = column.oneOriginValue();
    site->tier = JS::InputReadTier::Wasm;
    site->introducedByDebugger = false;
    return true;
  }
  JSScript* script = frame.script();
  ScriptSource* ss = script->scriptSource();
  site->sourceId = ss ? ss->id() : 0;
  site->sourceStart = script->sourceStart();
  site->pcOffset = uint32_t(script->pcToOffset(frame.pc()));
  site->introducedByDebugger = IsIntroducedByDebugger(ss);
  if (frame.isIon()) {
    site->tier = JS::InputReadTier::Ion;
  } else if (frame.isBaseline()) {
    site->tier =
        frame.abstractFramePtr().asBaselineFrame()->runningInInterpreter()
            ? JS::InputReadTier::BaselineInterpreter
            : JS::InputReadTier::Baseline;
  } else {
    site->tier = JS::InputReadTier::Interpreter;
  }
  return true;
}

bool JS::GetInputReadSite(JSContext* cx, InputReadSite* site) {
  JS::AutoSuppressGCAnalysis nogc(cx);
  for (js::AllFramesIter i(cx); !i.done(); ++i) {
    if (js::ReadSiteOfFrame(i, site)) {
      return true;
    }
  }
  return false;
}

// What tells a script from all others, also from one that took its address
// later.
static mozilla::HashNumber HashOfScript(JSScript* script) {
  const js::ScriptSource* source = script->scriptSource();
  return mozilla::HashGeneric(source ? source->id() : 0, script->sourceStart(),
                              script->toStringStart());
}

uint32_t JS::HashOfPageStack(JSContext* cx, size_t frames, JS::Realm** reader) {
  JS::AutoSuppressGCAnalysis nogc(cx);
  mozilla::HashNumber hash = 0;
  auto noteReader = [&reader](JS::Realm* realm) {
    if (reader && !*reader) {
      *reader = realm;
    }
  };
  if (reader) {
    *reader = nullptr;
  }
  for (js::ActivationIterator activation(cx); !activation.done();
       ++activation) {
    if (!activation->isJit()) {
      js::InterpreterFrameIterator frame(activation->asInterpreter());
      for (; !frame.done() && frames != 0; ++frame) {
        // Functions with the same bytecode share it, so the pc is not enough.
        JSScript* script = frame.frame()->script();
        hash = mozilla::AddToHash(hash, HashOfScript(script), frame.pc());
        if (!script->selfHosted()) {
          noteReader(script->realm());
          frames--;
        }
      }
      continue;
    }
    js::JitFrameIter frame(activation->asJit());
    for (; !frame.done() && frames != 0; ++frame) {
      if (frame.isJSJit()) {
        const js::jit::JSJitFrameIter& jit = frame.asJSJit();
        if (!jit.isScripted()) {
          continue;
        }
        // Other code can have had this address before. That of one script is
        // the same each time but when it is optimised.
        hash = mozilla::AddToHash(hash, HashOfScript(jit.script()));
        if (jit.isIonScripted()) {
          const auto id = jit.ionScript()->compilationId();
          hash = mozilla::AddToHash(hash, mozilla::HashBytes(&id, sizeof(id)));
        } else if (jit.baselineFrame()->runningInInterpreter()) {
          // All code there returns to the same address.
          hash = mozilla::AddToHash(hash, jit.baselineFrame()->interpreterPC());
        }
      }
      // In optimised code each call has an address of its own, also one of a
      // function that was inlined. So it stands for all frames there.
      hash = mozilla::AddToHash(hash, frame.resumePCinCurrentFrame());
      if (!frame.isSelfHostedIgnoringInlining()) {
        if (frame.isJSJit()) {
          noteReader(frame.asJSJit().script()->realm());
        }
        frames--;
      }
    }
  }
  return hash;
}

void JS::ForEachInputReadCaller(
    JSContext* cx, size_t max, bool withOutermost,
    mozilla::FunctionRef<void(const InputReadCaller&)> tell) {
  JS::AutoSuppressGCAnalysis nogc(cx);
  struct Frame {
    InputReadSite site;
    JSScript* script;
    jsbytecode* pc;
    JSAtom* function;
    uint32_t functionHash;
    // Of a frame without a script.
    ScriptPlace place;
  };
  const JSSubsumesOp subsumes = cx->runtime()->securityCallbacks->subsumes;
  auto tellFrame = [&](const Frame& frame) {
    tell({frame.site, frame.functionHash, [&] {
            const ScriptPlace place =
                frame.script ? ScriptPlace(cx, frame.script, frame.pc)
                             : frame.place;
            return place.toLocation(cx, frame.site.filename, frame.function);
          }});
  };

  mozilla::Maybe<JSPrincipals*> reader;
  mozilla::Maybe<Frame> outermost;
  size_t nearest = withOutermost ? max - 1 : max;
  for (js::AllFramesIter i(cx); !i.done() && (nearest != 0 || withOutermost);
       ++i) {
    InputReadSite site;
    if (!js::ReadSiteOfFrame(i, &site)) {
      continue;
    }
    JSPrincipals* principals = site.realm ? site.realm->principals() : nullptr;
    if (!reader) {
      reader.emplace(principals);
      continue;
    }
    if (site.introducedByDebugger ||
        (principals != *reader && subsumes && !subsumes(*reader, principals))) {
      continue;
    }
    const bool hasScript = i.hasScript();
    JSAtom* name = hasScript ? NameOfScriptedFunction(i) : nullptr;
    const uint32_t functionHash =
        hasScript && i.isFunctionFrame()
            ? mozilla::HashGeneric(1, name ? name->hash() : 0)
            : 0;
    const Frame frame{site,
                      hasScript ? i.script() : nullptr,
                      hasScript ? i.pc() : nullptr,
                      name,
                      functionHash,
                      hasScript ? ScriptPlace() : ScriptPlace(i)};
    if (nearest != 0) {
      tellFrame(frame);
      nearest--;
    } else {
      outermost.reset();
      outermost.emplace(frame);
    }
  }
  if (outermost) {
    tellFrame(*outermost);
  }
}

void JS::SetInputReportCallbacks(JSContext* cx,
                                 const InputReportCallbacks* callbacks) {
  cx->inputReportCallbacks = callbacks;
}

const JS::InputReportCallbacks* JS::GetInputReportCallbacks(JSContext* cx) {
  return cx->inputReportCallbacks;
}

void JS::ReportInputRecord(JSContext* cx, const InputRecord& record) {
  if (cx->inputReportCallbacks && cx->inputReportCallbacks->report) {
    cx->inputReportCallbacks->report(cx, record);
  }
}

namespace {

bool IsIgnoredInputMiss(jsid id) {
  if (!id.isString()) {
    return false;
  }
  JSLinearString* key = id.toAtom();
  return js::StringEqualsLiteral(key, "__v_isRef") ||
         js::StringEqualsLiteral(key, "__v_isReactive") ||
         js::StringEqualsLiteral(key, "__v_isReadonly") ||
         js::StringEqualsLiteral(key, "__v_isShallow") ||
         js::StringEqualsLiteral(key, "__v_raw") ||
         js::StringEqualsLiteral(key, "__v_skip") ||
         js::StringEqualsLiteral(key, "$$typeof") ||
         js::StringEqualsLiteral(key, "toJSON") ||
         js::StringEqualsLiteral(key, "then") ||
         js::StringEqualsLiteral(key, "valueOf") ||
         js::StringEqualsLiteral(key, "toString") ||
         js::StringEqualsLiteral(key, "__proto__") ||
         js::StringEqualsLiteral(key, "constructor");
}

const char* InputGetOperation(JSContext* cx) {
  for (js::AllFramesIter i(cx); !i.done(); ++i) {
    const char* filename =
        i.hasScript() ? JS_GetScriptFilename(i.script()) : i.filename();
    if (!filename || strcmp(filename, "self-hosted") == 0) {
      continue;
    }
    if (i.hasScript() && i.pc()) {
      JSOp op = JSOp(*i.pc());
      if (op == JSOp::GetElem || op == JSOp::GetElemSuper) {
        return "GetElem";
      }
    }
    return "GetProp";
  }
  return "GetProp";
}

bool CopyInputString(JSContext* cx, JSLinearString* string, size_t limit,
                     js::UniquePtr<char16_t, JS::FreePolicy>* out,
                     size_t* length) {
  *length = std::min(string->length(), limit);
  js::UniquePtr<char16_t, JS::FreePolicy> chars(
      cx->pod_malloc<char16_t>(std::max(*length, size_t{1})));
  if (!chars) {
    JS_ClearPendingException(cx);
    return false;
  }
  JS::AutoCheckCannotGC nogc;
  if (string->hasLatin1Chars()) {
    const JS::Latin1Char* source = string->latin1Chars(nogc);
    for (size_t i = 0; i < *length; ++i) {
      chars.get()[i] = source[i];
    }
  } else {
    std::copy_n(string->twoByteChars(nogc), *length, chars.get());
  }
  *out = std::move(chars);
  return true;
}

const char* InputValueTag(const Value& value) {
  if (value.isNumber()) {
    return "[number]";
  }
  if (value.isBoolean()) {
    return "[boolean]";
  }
  if (value.isBigInt()) {
    return "[bigint]";
  }
  if (value.isSymbol()) {
    return "[symbol]";
  }
  return nullptr;
}

// A property record with what the mark of its object says.
JS::InputRecord RecordOfMark(const InputObjectMetadata& meta) {
  JS::InputRecord record;
  record.kind = "property";
  record.taintSourceMask = meta.taintSourceMask;
  record.markId = meta.markId;
  record.via = InputMarkViaName(meta.via);
  record.inputNames = meta.hasInputKey;
  record.lastStep = meta.wholeStep;
  record.senders = meta.sender;
  return record;
}

// The flow of an object that came out of one text or one message, and else none.
// The mark can go with its object before the record is reported, so this is a
// copy.
TaintFlow FlowOfObject(const InputObjectMetadata& meta) {
  return meta.wholeStep != 0 ? meta.representativeFlow : TaintFlow();
}

void EmitInputPropertyRecord(JSContext* cx, JS::InputRecord& record,
                             const char* source, const char* operation,
                             Handle<JSLinearString*> key, bool present,
                             HandleValue value, bool hasValue) {
  js::UniquePtr<char16_t, JS::FreePolicy> keyChars;
  size_t keyLength = 0;
  // Gecko cuts keys at 256 UTF-16 units; keep one more to preserve key_cut.
  if (!CopyInputString(cx, key, 257, &keyChars, &keyLength)) {
    return;
  }

  js::UniquePtr<char16_t, JS::FreePolicy> valueChars;
  size_t valueLength = 0;
  uint32_t valueHash = 0;
  const char* valueTag = nullptr;
  // A getter or a prototype can give a text of a cookie that the object that
  // was read knows nothing of.
  if (present && hasValue && !IsCookieText(value)) {
    if (value.isString()) {
      Rooted<JSLinearString*> linear(cx, value.toString()->ensureLinear(cx));
      if (!linear) {
        JS_ClearPendingException(cx);
        return;
      }
      if (!CopyInputString(cx, linear, 128, &valueChars, &valueLength)) {
        return;
      }
      valueHash = js::HashInputString(linear);
    } else {
      valueTag = InputValueTag(value);
    }
  }

  record.source = source;
  record.operation = operation;
  record.key = keyChars.get();
  record.keyLength = keyLength;
  record.hasKey = true;
  record.present = present;
  record.value = valueChars.get();
  record.valueLength = valueLength;
  record.valueHash = valueHash;
  record.valueTag = valueTag;
  // A value with taint is of its own steps, also when none of them has a
  // number.
  if (hasValue && value.isString() && value.toString()->isTainted()) {
    record.taint = &value.toString()->taint();
    record.textLength = value.toString()->length();
    record.lastStep = 0;
    record.senders = CollectSenders(value.toString()->taint());
    record.objectFlow = nullptr;
  }
  JS::ReportInputRecord(cx, record);
}

// Reports that |operation| threw |exception|, an error of the engine, on
// |text|.
void EmitTextErrorRecord(JSContext* cx, HandleString text,
                         const char* operation, HandleValue exception) {
  if (!exception.isObject() || !exception.toObject().is<ErrorObject>()) {
    return;
  }
  const JSErrorReport* report =
      exception.toObject().as<ErrorObject>().getErrorReport();
  if (!report || !report->message()) {
    return;
  }
  std::string message(report->message().c_str());
  Rooted<JSLinearString*> typeName(cx,
                                   js::GetErrorTypeName(cx, report->exnType));
  JS::UniqueChars type =
      typeName ? JS_EncodeStringToASCII(cx, typeName) : nullptr;
  if (!type) {
    return;
  }
  std::string error = std::string(type.get()) + ": " + message;

  Rooted<JSLinearString*> linear(cx, text->ensureLinear(cx));
  js::UniquePtr<char16_t, JS::FreePolicy> chars;
  size_t length = 0;
  if (!linear || !CopyInputString(cx, linear, 128, &chars, &length)) {
    return;
  }
  const uint32_t mask = CollectSourceMask(linear->taint());

  JS::InputRecord record;
  record.kind = "throw";
  record.source = "string";
  record.operation = operation;
  record.present = true;
  record.taintSourceMask = mask & kValidAttackerSourceMask;
  record.compareOnlySourceMask = mask & kCompareOnlySourceMask;
  record.value = chars.get();
  record.valueLength = length;
  record.valueHash = js::HashInputString(linear);
  record.taint = &linear->taint();
  record.textLength = linear->length();
  record.senders = CollectSenders(linear->taint());
  record.error = error.c_str();
  JS::ReportInputRecord(cx, record);
}

}  // namespace

void js::RecordInputObjectRead(JSContext* cx, JSObject* marked, jsid id,
                               bool present, const Value* value,
                               const char* operation) {
  if (!InputObjectsEnabled() || !marked || !marked->is<PlainObject>() ||
      !marked->hasFlag(ObjectFlag::IsInputObject) ||
      !cx->inputReportCallbacks || cx->suppressInputObjectRecordDepth_ > 0 ||
      cx->taintReportDispatchDepth > 0 || (!id.isString() && !id.isInt()) ||
      (!present && IsIgnoredInputMiss(id))) {
    return;
  }
  const InputObjectMetadata* meta =
      marked->zone()->inputObjectMetadata().lookup(marked);
  if (!meta || meta->taintSourceMask == 0u) {
    return;
  }
  JS::InputRecord record = RecordOfMark(*meta);
  const TaintFlow objectFlow = FlowOfObject(*meta);
  record.objectFlow = &objectFlow;
  const char* actualOperation = operation ? operation : InputGetOperation(cx);
  const bool hasValue = present && value != nullptr;
  RootedValue valueRoot(cx, hasValue ? *value : UndefinedValue());

  Rooted<JSLinearString*> key(cx, IdToString(cx, id));
  if (!key) {
    JS_ClearPendingException(cx);
    return;
  }
  EmitInputPropertyRecord(cx, record, "object", actualOperation, key, present,
                          valueRoot, hasValue);
}

void js::RecordInputCollectionRead(JSContext* cx, JSObject* marked,
                                   HandleValue key, bool present,
                                   const Value* value, const char* source,
                                   const char* operation) {
  if (!InputObjectsEnabled() || !marked ||
      !marked->hasFlag(ObjectFlag::IsInputObject) ||
      !cx->inputReportCallbacks || cx->suppressInputObjectRecordDepth_ > 0 ||
      cx->taintReportDispatchDepth > 0 || IsCookieText(key)) {
    return;
  }
  int32_t intKey = 0;
  const bool isStringKey = key.isString();
  if (!isStringKey) {
    if (key.isInt32()) {
      intKey = key.toInt32();
    } else if (!(key.isDouble() &&
                 mozilla::NumberEqualsInt32(key.toDouble(), &intKey))) {
      return;
    }
  }
  const InputObjectMetadata* meta =
      marked->zone()->inputObjectMetadata().lookup(marked);
  if (!meta || meta->taintSourceMask == 0u) {
    return;
  }
  JS::InputRecord record = RecordOfMark(*meta);
  const TaintFlow objectFlow = FlowOfObject(*meta);
  record.objectFlow = &objectFlow;
  const bool hasValue = present && value != nullptr;
  RootedValue valueRoot(cx, hasValue ? *value : UndefinedValue());

  Rooted<JSLinearString*> keyStr(
      cx, isStringKey ? key.toString()->ensureLinear(cx)
                      : js::Int32ToString<CanGC>(cx, intKey));
  if (!keyStr) {
    JS_ClearPendingException(cx);
    return;
  }
  EmitInputPropertyRecord(cx, record, source, operation, keyStr, present,
                          valueRoot, hasValue);
}

uint32_t js::HashInputString(const JSLinearString* str) {
  JS::AutoCheckCannotGC nogc;
  return str->hasLatin1Chars()
             ? JS::HashInputText(str->latin1Chars(nogc), str->length())
             : JS::HashInputText(str->twoByteChars(nogc), str->length());
}

void js::RecordTextError(JSContext* cx, HandleString text,
                         const char* operation) {
  if (MOZ_LIKELY(!text->isTainted()) || !cx->inputReportCallbacks ||
      cx->taintReportDispatchDepth > 0 || !cx->isExceptionPending() ||
      cx->isThrowingOutOfMemory() || cx->isThrowingOverRecursed()) {
    return;
  }
  RootedValue exception(cx);
  if (!cx->getPendingException(&exception)) {
    return;
  }
  JS::AutoSaveExceptionState saved(cx);
  EmitTextErrorRecord(cx, text, operation, exception);
  saved.restore();
}

bool JS::IsInTaintReportDispatch(JSContext* cx) {
  return cx->taintReportDispatchDepth > 0;
}

JS::AutoTaintReportDispatch::AutoTaintReportDispatch(JSContext* cx) : cx_(cx) {
  cx_->taintReportDispatchDepth++;
}

JS::AutoTaintReportDispatch::~AutoTaintReportDispatch() {
  MOZ_ASSERT(cx_->taintReportDispatchDepth > 0);
  cx_->taintReportDispatchDepth--;
}

mozilla::Atomic<bool, mozilla::Relaxed> js::gInputObjectsEnabled(false);

void JS::SetInputObjectsEnabled(bool enabled) {
  js::gInputObjectsEnabled = enabled;
}

bool JS::GetInputObjectsEnabled() { return js::gInputObjectsEnabled; }

mozilla::Atomic<bool, mozilla::Relaxed> js::gInputComparisonsEnabled(false);

void JS::SetInputComparisonsEnabled(bool enabled) {
  js::gInputComparisonsEnabled = enabled;
}

bool JS::GetInputComparisonsEnabled() { return js::gInputComparisonsEnabled; }

mozilla::Atomic<bool, mozilla::Relaxed> js::gInputLookupsEnabled(false);

void JS::SetInputLookupsEnabled(bool enabled) {
  js::gInputLookupsEnabled = enabled;
}

bool JS::GetInputLookupsEnabled() { return js::gInputLookupsEnabled; }

mozilla::Atomic<bool, mozilla::Relaxed> js::gInputCompareCookies(false);

void JS::SetInputCompareCookies(bool enabled) {
  js::gInputCompareCookies = enabled;
}

bool JS::GetInputCompareCookies() { return js::gInputCompareCookies; }

void JS::FlushJITAndCachesForInputObjects(JSContext* cx) {
  JSRuntime* rt = cx->runtime();
  js::ReleaseAllJITCode(rt->gcContext());
  rt->caches().megamorphicCache.bumpGeneration();
  if (auto& setCache = rt->caches().megamorphicSetPropCache) {
    setCache->bumpGeneration();
  }
  for (js::RealmsIter realm(rt); !realm.done(); realm.next()) {
    realm->plainObjectAssignCache.purge();
  }
}
