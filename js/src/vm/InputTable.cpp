/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "vm/InputTable.h"

#include "mozilla/HashFunctions.h"
#include "mozilla/Maybe.h"

#include <algorithm>
#include <iterator>

#include "jsapi.h"

#include "builtin/MapObject.h"
#include "builtin/ModuleObject.h"
#include "builtin/OrderedHashTableObject.h"
#include "js/friend/WindowProxy.h"
#include "js/Proxy.h"
#include "vm/ArgumentsObject.h"
#include "vm/ArrayObject.h"
#include "vm/GlobalObject.h"
#include "vm/JSContext.h"
#include "vm/JSFunction.h"
#include "vm/NativeObject.h"
#include "vm/ProxyObject.h"
#include "vm/StringObject.h"
#include "vm/StringType.h"
#include "vm/TypedArrayObject.h"

#include "vm/JSAtomUtils-inl.h"
#include "vm/JSContext-inl.h"
#include "vm/NativeObject-inl.h"

using namespace js;

namespace {

// Whether |id| is a property that the engine gives |obj|, a function, perhaps
// only when somebody asks for it.
bool IsNameOfFunction(JSContext* cx, NativeObject* obj, jsid id) {
  return obj->is<JSFunction>() &&
         (id.isAtom(cx->names().length) || id.isAtom(cx->names().name) ||
          id.isAtom(cx->names().prototype));
}

bool HasOwnName(JSContext* cx, NativeObject* obj, jsid id) {
  return (id.isInt() && obj->containsDenseElement(uint32_t(id.toInt()))) ||
         IsNameOfFunction(cx, obj, id) || obj->containsPure(id);
}

NativeObject* NativePrototype(NativeObject* obj) {
  JSObject* proto = obj->staticPrototype();
  return proto && proto->is<NativeObject>() ? &proto->as<NativeObject>()
                                            : nullptr;
}

// Whether the page made |proto|, and neither the engine nor the DOM.
bool IsPrototypeOfPage(NativeObject* proto) {
  return JS::IdentifyStandardInstance(proto) != JSProto_Null;
}

// Calls |note| with the first |Max| names of |obj| that no object from |first|
// on down the chain of prototypes to |obj| has. Returns how many there are.
template <size_t Max, typename Note>
uint32_t WalkOwnNames(JSContext* cx, NativeObject* first, NativeObject* obj,
                      Note note) {
  auto isHidden = [&](jsid id) {
    for (NativeObject* cur = first; cur != obj; cur = NativePrototype(cur)) {
      if (HasOwnName(cx, cur, id)) {
        return true;
      }
    }
    return false;
  };
  uint32_t total = 0;
  for (uint32_t i = 0; i < obj->getDenseInitializedLength(); i++) {
    jsid id = PropertyKey::Int(int32_t(i));
    if (obj->containsDenseElement(i) && !isHidden(id) && total++ < Max) {
      note(id);
    }
  }

  // The properties come newest first, so the last ones are the first names.
  // Indexes stand before all other names, in ascending order.
  jsid texts[Max];
  jsid indexes[Max];
  size_t textCount = 0;
  size_t indexCount = 0;
  for (ShapePropertyIter<NoGC> iter(obj->shape()); !iter.done(); iter++) {
    jsid id = iter->key();
    if (id.isSymbol() || IsNameOfFunction(cx, obj, id) || isHidden(id)) {
      continue;
    }
    if (id.isInt()) {
      indexes[indexCount++ % Max] = id;
    } else {
      texts[textCount++ % Max] = id;
    }
  }
  const size_t indexesKept = std::min(indexCount, Max);
  std::sort(indexes, indexes + indexesKept,
            [](jsid a, jsid b) { return a.toInt() < b.toInt(); });
  for (size_t i = 0; i < indexesKept && total + i < Max; i++) {
    note(indexes[i]);
  }
  total += indexCount;
  for (size_t i = 0; i < std::min(textCount, Max) && total + i < Max; i++) {
    note(texts[(textCount - 1 - i) % Max]);
  }
  return total + textCount;
}

// Calls |note| with the first |Max| texts among the keys. Returns how many keys
// are texts. The walk ends at the text after these, and all keys from there on
// count, so that a lookup in a large collection does not read all of it.
template <size_t Max, typename Note>
uint32_t WalkKeys(JSObject* collection, Note note) {
  uint32_t texts = 0;
  uint32_t others = 0;
  auto noteKey = [&](const Value& key) {
    if (!key.isString()) {
      others++;
      return true;
    }
    if (texts == Max) {
      return false;
    }
    texts++;
    note(AtomToId(&key.toString()->asAtom()));
    return true;
  };
  auto walk = [&](const auto& table, auto keyOf) {
    const bool sawAll = table.forEachEntry(
        [&](const auto& entry) { return noteKey(keyOf(entry)); });
    return sawAll ? texts : table.count() - others;
  };
  return collection->is<MapObject>()
             ? walk(MapObject::Table(&collection->as<MapObject>()),
                    [](const auto& entry) { return entry.key.get(); })
             : walk(SetObject::Table(&collection->as<SetObject>()),
                    [](const auto& entry) { return entry.get(); });
}

template <size_t Max, typename Note>
uint32_t WalkNames(JSContext* cx, JSObject* table, InputTableNames names,
                   Note note) {
  JS::AutoCheckCannotGC nogc;
  if (names == InputTableNames::Keys) {
    return WalkKeys<Max>(table, note);
  }
  if (table->is<ModuleNamespaceObject>()) {
    uint32_t total = 0;
    for (JSAtom* name : table->as<ModuleNamespaceObject>().exports()) {
      if (total++ < Max) {
        note(AtomToId(name));
      }
    }
    return total;
  }
  auto* first = &table->as<NativeObject>();
  if (first->getClass()->isDOMClass()) {
    first = NativePrototype(first);
  }
  uint32_t total = 0;
  for (NativeObject* obj = first; obj; obj = NativePrototype(obj)) {
    if (obj == table || IsPrototypeOfPage(obj)) {
      total += WalkOwnNames<Max>(
          cx, first, obj, [&, before = total, noted = 0u](jsid id) mutable {
            if (before + noted++ < Max) {
              note(id);
            }
          });
    }
  }
  return total;
}

// The function that |obj| inherits as its constructor.
JSFunction* ConstructorOf(JSContext* cx, NativeObject* obj) {
  for (NativeObject* proto = NativePrototype(obj); proto;
       proto = NativePrototype(proto)) {
    mozilla::Maybe<PropertyInfo> prop =
        proto->lookupPure(cx->names().constructor);
    if (prop.isSome()) {
      const Value value = prop->isDataProperty() ? proto->getSlot(prop->slot())
                                                 : UndefinedValue();
      return value.isObject() && value.toObject().is<JSFunction>()
                 ? &value.toObject().as<JSFunction>()
                 : nullptr;
    }
  }
  return nullptr;
}

// Its name, or null when it has none.
JSAtom* ConstructorName(JSContext* cx, JSObject* table) {
  if (!table->is<NativeObject>()) {
    return nullptr;
  }
  JSFunction* constructor = ConstructorOf(cx, &table->as<NativeObject>());
  if (!constructor || constructor->hasGuessedAtom()) {
    return nullptr;
  }
  JSAtom* name = constructor->maybePartialDisplayAtom();
  return name && !name->empty() ? name : nullptr;
}

const char* NameOfClass(JSObject* table) {
  return ToWindowIfWindowProxy(table)->getClass()->name;
}

// Whether the names of |table| are the same as long as its shape and its number
// of elements are.
bool HasNamesOfItsShape(JSObject* table, InputTableNames names) {
  if (names == InputTableNames::Keys || !table->is<NativeObject>() ||
      table->getClass()->isDOMClass()) {
    return false;
  }
  auto* obj = &table->as<NativeObject>();
  JSObject* proto = obj->staticPrototype();
  return (!obj->getDenseInitializedLength() || obj->denseElementsArePacked()) &&
         (!proto || (proto->is<NativeObject>() &&
                     !IsPrototypeOfPage(&proto->as<NativeObject>())));
}

// An object that holds a list, whose other names tell nothing.
bool IsList(JSObject* obj) {
  return obj->is<ArrayObject>() || obj->is<TypedArrayObject>() ||
         obj->is<ArgumentsObject>() || obj->is<StringObject>();
}

bool GivesNames(JSObject* obj, InputTableNames names) {
  return names == InputTableNames::Keys || obj->is<ModuleNamespaceObject>() ||
         (obj->is<NativeObject>() && !obj->is<GlobalObject>() && !IsList(obj));
}

}  // namespace

JSObject* InputTableReader::named() const {
  JSObject* obj = table_;
  while (IsScriptedProxy(obj) && obj->as<ProxyObject>().target()) {
    obj = obj->as<ProxyObject>().target();
  }
  return obj;
}

bool InputTableReader::read(JSContext* cx) {
  if (names_ == InputTableNames::Properties && IsList(table_)) {
    return false;
  }
  if (GivesNames(named(), names_)) {
    readNames(cx);
  }
  if (total_ == 0 && (table_->is<ProxyObject>() || table_->is<GlobalObject>() ||
                      table_->getClass()->isDOMClass())) {
    hash_ = mozilla::HashString(NameOfClass(table_));
    return true;
  }
  return total_ != 0;
}

void InputTableReader::readNames(JSContext* cx) {
  LastInputTables& last = cx->caches().lastInputTables;
  const bool isOfShape = HasNamesOfItsShape(table_, names_);
  const uint32_t elements =
      isOfShape ? table_->as<NativeObject>().getDenseInitializedLength() : 0;
  if (isOfShape) {
    for (const LastInputTables::Entry& entry : last.entries) {
      if (entry.shape == table_->shape() && entry.elements == elements) {
        total_ = entry.total;
        hash_ = entry.hash;
        return;
      }
    }
  }
  mozilla::HashNumber hash = 0;
  total_ = WalkNames<kMaxNames>(cx, named(), names_, [&hash](jsid id) {
    hash = mozilla::AddToHash(
        hash, id.isInt() ? uint32_t(id.toInt()) : id.toAtom()->hash());
  });
  JSAtom* constructor = ConstructorName(cx, table_);
  hash_ = mozilla::AddToHash(hash, total_,
                             constructor
                                 ? constructor->hash()
                                 : mozilla::HashString(NameOfClass(table_)));
  if (isOfShape) {
    last.entries[last.next++ % std::size(last.entries)] = {
        table_->shape(), elements, total_, hash_};
  }
}

bool InputTableReader::describe(JSContext* cx,
                                JS::MutableHandle<JSString*> constructor,
                                JS::MutableHandleIdVector names) const {
  if (total_ != 0) {
    if (!names.reserve(std::min(size_t(total_), kMaxNames))) {
      return false;
    }
    WalkNames<kMaxNames>(cx, named(), names_,
                         [&names](jsid id) { names.infallibleAppend(id); });
    constructor.set(ConstructorName(cx, table_));
  }
  if (!constructor.get()) {
    constructor.set(JS_NewStringCopyZ(cx, NameOfClass(table_)));
  }
  return constructor.get() != nullptr;
}

bool js::AppendNameOfTable(JSContext* cx, JSObject* table, size_t max,
                           Vector<char16_t, 64, SystemAllocPolicy>* name) {
  JS::AutoCheckCannotGC nogc;
  if (JSAtom* constructor = ConstructorName(cx, table)) {
    const size_t length = std::min(constructor->length(), max);
    return constructor->hasLatin1Chars()
               ? name->append(constructor->latin1Chars(nogc), length)
               : name->append(constructor->twoByteChars(nogc), length);
  }
  const char* ofClass = NameOfClass(table);
  return name->append(ofClass, std::min(strlen(ofClass), max));
}
