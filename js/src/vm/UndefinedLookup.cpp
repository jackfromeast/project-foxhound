/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "vm/UndefinedLookup.h"

#include "mozilla/HashFunctions.h"
#include "mozilla/Maybe.h"
#include "mozilla/Span.h"

#include <algorithm>
#include <string.h>

#include "jsfriendapi.h"
#include "jstaint.h"

#include "js/friend/TaintInputReport.h"
#include "js/friend/WindowProxy.h"
#include "js/Vector.h"
#include "js/Wrapper.h"
#include "proxy/ScriptedProxyHandler.h"
#include "vm/BytecodeUtil.h"
#include "vm/EnvironmentObject.h"
#include "vm/FrameIter.h"
#include "vm/GlobalObject.h"
#include "vm/InputTable.h"
#include "vm/JSContext.h"
#include "vm/JSObject.h"
#include "vm/JSScript.h"
#include "vm/PlainObject.h"
#include "vm/ProxyObject.h"
#include "vm/StringType.h"
#include "vm/TypedArrayObject.h"

#include "vm/JSObject-inl.h"
#include "vm/JSScript-inl.h"

using namespace js;

mozilla::Atomic<uint32_t, mozilla::Relaxed> js::gNameLookups(0);

static void SetRecorded(uint32_t kind, bool enabled) {
  if (enabled) {
    gNameLookups |= kind;
  } else {
    gNameLookups &= ~kind;
  }
}

void JS::SetUndefinedLookupsEnabled(bool enabled) {
  SetRecorded(kUndefinedLookups, enabled);
}
bool JS::GetUndefinedLookupsEnabled() { return UndefinedLookupsEnabled(); }

void JS::SetClobberingLookupsEnabled(bool enabled) {
  SetRecorded(kClobberingLookups, enabled);
}
bool JS::GetClobberingLookupsEnabled() { return ClobberingLookupsEnabled(); }

namespace {

// The frames that tell one lookup from another, as for the callers of a read.
constexpr size_t kFrames = 9;
constexpr size_t kMaxKey = 257;
constexpr size_t kMaxTable = 64;
constexpr size_t kMaxPrototypes = 10000;

using Chars = Vector<char16_t, 64, SystemAllocPolicy>;

// What asked for the name.
enum class Asker : uint8_t {
  GetProp,
  GetElem,
  In,
  Name,
  ForIn,
  // A function that is called there, of the engine or of the browser.
  Call,
  // An instruction that asks whether a name is there and gives the page no
  // answer, such as a write or the declaration of a variable.
  None,
  // An instruction that asks for itself, to end a loop or to delete a name.
  Engine,
};

const char* NameOfAsker(Asker asker) {
  switch (asker) {
    case Asker::GetProp:
      return "GetProp";
    case Asker::GetElem:
      return "GetElem";
    case Asker::In:
      return "In";
    case Asker::Name:
      return "Name";
    case Asker::ForIn:
      return "ForIn";
    case Asker::Call:
    case Asker::None:
    case Asker::Engine:
      return "Call";
  }
  MOZ_CRASH("Unexpected asker");
}

// Who asks for |id| at |pc|. A getter or a setter of the browser runs at the
// instruction that calls it, and asks for names of its own.
Asker AskerAt(JSScript* script, jsbytecode* pc, jsid id) {
  auto ofName = [&](Asker asker) {
    return id.isAtom(script->getAtom(pc)) ? asker : Asker::Call;
  };
  switch (JSOp(*pc)) {
    case JSOp::GetProp:
    case JSOp::GetPropSuper:
      return ofName(Asker::GetProp);
    case JSOp::GetName:
    case JSOp::GetGName:
    case JSOp::GetBoundName:
      return ofName(Asker::Name);
    case JSOp::GetElem:
    case JSOp::GetElemSuper:
      return Asker::GetElem;
    case JSOp::In:
      return Asker::In;
    case JSOp::Iter:
      return Asker::ForIn;
    case JSOp::CloseIter:
    case JSOp::DelName:
      return Asker::Engine;
    default:
      break;
  }
  return IsInvokePC(pc) || IsSpreadPC(pc) ? Asker::Call : Asker::None;
}

// What the engine takes an object for whose names its own code at |frame| asks
// for (JS::NameLookup), or null.
const char* OptionsOfFrame(const AllFramesIter& frame) {
  JSFunction* function =
      frame.hasScript() ? frame.script()->function() : nullptr;
  JSAtom* name = function ? function->maybePartialDisplayAtom() : nullptr;
  return name && StringEqualsLiteral(name, "ObjectOrReflectDefineProperty")
             ? "PropertyDescriptor"
             : nullptr;
}

// Whether |obj| is the Object.prototype of its realm.
bool IsObjectPrototype(JSObject* obj) {
  return obj->is<PlainObject>() &&
         obj->nonCCWGlobal().maybeGetPrototype(JSProto_Object) == obj;
}

// The object that a question for |trap| goes to behind the proxies of the page
// that have no such trap, or null when one of them has it.
JSObject* BehindProxies(JSContext* cx, JSObject* obj, PropertyName* trap) {
  while (IsScriptedProxy(obj)) {
    JSObject* handler = ScriptedProxyHandler::handlerObject(obj);
    NativeObject* holder = nullptr;
    PropertyResult prop;
    if (!handler ||
        !LookupPropertyPure(cx, handler, NameToId(trap), &holder, &prop) ||
        prop.isFound()) {
      return nullptr;
    }
    obj = obj->as<ProxyObject>().target();
    if (!obj) {
      return nullptr;
    }
  }
  return obj;
}

// Whether a question for |trap| goes through the prototypes of |obj| to the
// Object.prototype of a realm, when no object before it has the answer. With a
// proxy in it a chain can be a circle, which the lookup itself goes round until
// the page is interrupted.
bool EndsInObjectPrototype(JSContext* cx, JSObject* obj, PropertyName* trap) {
  JS::AutoCheckCannotGC nogc;
  for (size_t steps = 0; obj && steps < kMaxPrototypes; steps++) {
    obj = BehindProxies(cx, obj, trap);
    if (obj && IsWrapper(obj)) {
      obj = UncheckedUnwrap(obj, /* stopAtWindowProxy = */ false);
    }
    if (!obj || obj->hasDynamicPrototype()) {
      return false;
    }
    if (IsObjectPrototype(obj)) {
      return true;
    }
    obj = obj->staticPrototype();
  }
  return false;
}

bool AppendChars(JSLinearString* str, size_t max, Chars* chars) {
  JS::AutoCheckCannotGC nogc;
  const size_t length = std::min(str->length(), max);
  return str->hasLatin1Chars() ? chars->append(str->latin1Chars(nogc), length)
                               : chars->append(str->twoByteChars(nogc), length);
}

// One lookup, on its way to the embedder.
class MOZ_STACK_CLASS Recorder {
 public:
  Recorder(JSContext* cx, HandleValue object, HandleId id,
           const char* options = nullptr)
      : cx_(cx), object_(object), id_(id), options_(options) {}

  void undefined() { report(nullptr, false); }
  void found(const char* answeredBy) { report(answeredBy, true); }

 private:
  void report(const char* answeredBy, bool isFound);
  // What tells this lookup from all others, or nothing when no code of a page
  // asks.
  mozilla::Maybe<uint64_t> hash(const char* answeredBy, bool isFound,
                                JS::Realm** reader) const;
  bool appendTable(Chars* table) const;

  JSContext* const cx_;
  // The object that was asked, or a primitive.
  const HandleValue object_;
  // Void for a loop, which asks for no name.
  const HandleId id_;
  const char* const options_;
};

mozilla::Maybe<uint64_t> Recorder::hash(const char* answeredBy, bool isFound,
                                        JS::Realm** reader) const {
  const uint32_t stack = JS::HashOfPageStack(cx_, kFrames, reader);
  if (!*reader) {
    return mozilla::Nothing();
  }
  const JSClass* clasp =
      object_.isObject() ? object_.toObject().getClass() : nullptr;
  const uint32_t name = id_.isAtom() ? id_.toAtom()->hash() : 0;
  return mozilla::Some(uint64_t(stack) << 32 |
                       mozilla::HashGeneric(name, clasp, answeredBy, isFound));
}

bool Recorder::appendTable(Chars* table) const {
  if (object_.isObject()) {
    return AppendNameOfTable(cx_, &object_.toObject(), kMaxTable, table);
  }
  const char* name = object_.isString()    ? "String"
                     : object_.isNumber()  ? "Number"
                     : object_.isBoolean() ? "Boolean"
                     : object_.isBigInt()  ? "BigInt"
                                           : "Symbol";
  return table->append(name, strlen(name));
}

void Recorder::report(const char* answeredBy, bool isFound) {
  const JS::InputReportCallbacks* callbacks = cx_->inputReportCallbacks;
  if (!callbacks || !callbacks->reportNameLookup ||
      cx_->suppressInputObjectRecordDepth_ > 0 ||
      cx_->taintReportDispatchDepth > 0 || cx_->isExceptionPending()) {
    return;
  }
  // A name that is an input itself has a lookup record, and one that came out
  // of a cookie is shown nowhere.
  if (AutoKeyOfTraps::isNameOfOperation(cx_, id_)) {
    return;
  }

  JS::NameLookup lookup(object_, id_);
  JS::Realm* reader = nullptr;
  mozilla::Maybe<uint64_t> known = hash(answeredBy, isFound, &reader);
  if (!known || (callbacks->knowsNameLookup &&
                 callbacks->knowsNameLookup(cx_, reader, *known))) {
    return;
  }
  lookup.hash = *known;

  Asker asker = Asker::None;
  {
    JS::AutoSuppressGCAnalysis nogc(cx_);
    AllFramesIter frame(cx_);
    lookup.options = options_;
    while (!frame.done() && !ReadSiteOfFrame(frame, &lookup.site)) {
      if (!lookup.options) {
        lookup.options = OptionsOfFrame(frame);
      }
      ++frame;
    }
    if (frame.done() || !frame.hasScript()) {
      return;
    }
    asker =
        id_.isVoid() ? Asker::ForIn : AskerAt(frame.script(), frame.pc(), id_);
  }
  if (asker == Asker::Engine || (asker == Asker::None && isFound)) {
    return;
  }
  lookup.operation = NameOfAsker(asker);
  lookup.isFound = isFound;
  lookup.answeredBy = answeredBy;

  Chars key;
  Chars table;
  if ((id_.isAtom() && !AppendChars(id_.toAtom(), kMaxKey, &key)) ||
      !appendTable(&table)) {
    return;
  }
  lookup.hasKey = !id_.isVoid();
  lookup.key = mozilla::Span(key.begin(), key.length());
  lookup.table = mozilla::Span(table.begin(), table.length());
  callbacks->reportNameLookup(cx_, lookup);
}

// Lists are asked for numbers all the time, also for such as -1, and no text
// can supply a symbol.
bool IsRecordedName(jsid id) {
  return id.isAtom() && ToTypedArrayIndex(id).isNothing();
}

// Whether the embedder may have elements that are asked for a name of |obj|: it
// is a window, or a proxy, as the document and lists of elements are.
bool MayAskElements(JSObject* obj) {
  return IsWindow(obj) || obj->is<ProxyObject>();
}

}  // namespace

void js::RecordUndefinedLookup(JSContext* cx, HandleValue object, HandleId id,
                               JSObject* last) {
  if (!IsRecordedName(id) || !IsObjectPrototype(last) ||
      (!UndefinedLookupsEnabled() &&
       !(object.isObject() && MayAskElements(&object.toObject())))) {
    return;
  }
  Recorder(cx, object, id).undefined();
}

void js::RecordUndefinedIn(JSContext* cx, HandleObject object, HandleId id,
                           const char* options) {
  if (!IsRecordedName(id) ||
      (!UndefinedLookupsEnabled() && !MayAskElements(object)) ||
      !EndsInObjectPrototype(cx, object, cx->names().has)) {
    return;
  }
  RootedValue value(cx, ObjectValue(*object));
  Recorder(cx, value, id, options).undefined();
}

void js::RecordLoopOverNames(JSContext* cx, HandleObject object) {
  if (!EndsInObjectPrototype(cx, object, cx->names().getPrototypeOf)) {
    return;
  }
  RootedValue value(cx, ObjectValue(*object));
  RootedId none(cx, JS::PropertyKey::Void());
  Recorder(cx, value, none).undefined();
}

void js::RecordLookupOfName(JSContext* cx, HandleObject envChain,
                            HandleObject found, HandleId id) {
  if (!IsRecordedName(id)) {
    return;
  }
  RootedValue asked(cx);
  if (!found) {
    asked.setObject(*cx->global());
    if (EndsInObjectPrototype(cx, cx->global(), cx->names().has)) {
      Recorder(cx, asked, id).undefined();
    }
    return;
  }
  const JS::InputReportCallbacks* callbacks = cx->inputReportCallbacks;
  if (!ClobberingLookupsEnabled() || !callbacks ||
      !callbacks->isAnsweredByElements) {
    return;
  }
  // Of several the last one, since that is the document.
  for (RootedObject env(cx, envChain); env && env != found;
       env = env->enclosingEnvironment()) {
    if (env->is<WithEnvironmentObject>() &&
        callbacks->isAnsweredByElements(
            &env->as<WithEnvironmentObject>().object())) {
      asked.setObject(env->as<WithEnvironmentObject>().object());
    }
  }
  if (asked.isObject()) {
    Recorder(cx, asked, id).found(nullptr);
  }
}

void js::RecordBoundName(JSContext* cx, HandleObject found, HandleId id) {
  RootedObject envChain(cx);
  {
    FrameIter frame(cx);
    if (!frame.done() && frame.hasScript()) {
      envChain = frame.environmentChain(cx);
    }
  }
  if (envChain) {
    RecordLookupOfName(cx, envChain, found, id);
  }
}

void JS::ReportUndefinedName(JSContext* cx, HandleObject object, HandleId id) {
  if (IsRecordedName(id) &&
      EndsInObjectPrototype(cx, object, cx->names().get)) {
    RootedValue value(cx, ObjectValue(*object));
    Recorder(cx, value, id).undefined();
  }
}

void JS::ReportFoundName(JSContext* cx, HandleObject object, HandleId id,
                         const char* answeredBy) {
  if (IsRecordedName(id)) {
    RootedValue value(cx, ObjectValue(*object));
    Recorder(cx, value, id).found(answeredBy);
  }
}
