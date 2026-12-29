/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: the table of a lookup record (vm/InputCompare.h). An object, a Map
 * or a Set in which page code looks a string up tells with its names what the
 * code accepts. They are read without running a getter, a proxy trap or any
 * other code.
 */

#ifndef vm_InputTable_h
#define vm_InputTable_h

#include "mozilla/Attributes.h"

#include <stddef.h>
#include <stdint.h>

#include "js/friend/TaintInputReport.h"
#include "js/RootingAPI.h"
#include "js/Vector.h"

namespace js {

class NativeObject;
class Shape;

// Which names of a table count: those of its properties, or the keys of a Map
// or a Set.
enum class InputTableNames : uint8_t { Properties, Keys };

class MOZ_STACK_CLASS InputTableReader final : public JS::InputTable {
 public:
  InputTableReader(JS::HandleObject table, InputTableNames names)
      : table_(table), names_(names) {}

  // Counts the names. Returns false for an object that is no table: one without
  // a name, an array, a typed array, a String object or an arguments object. A
  // proxy of the page gives the names of its target. Another proxy and a global
  // are tables that give no names, and an object of the DOM gives those of the
  // page's prototypes, such as a custom element has.
  [[nodiscard]] bool read(JSContext* cx);

  bool describe(JSContext* cx, JS::MutableHandle<JSString*> constructor,
                JS::MutableHandleIdVector names) const override;

 private:
  static constexpr size_t kMaxNames = 64;

  // The object whose names count.
  JSObject* named() const;
  void readNames(JSContext* cx);

  JS::HandleObject table_;
  InputTableNames names_;
};

// Appends up to |max| characters of the name that a record gives |table|: that
// of the function that it inherits as its constructor, or else of its class.
[[nodiscard]] bool AppendNameOfTable(
    JSContext* cx, JSObject* table, size_t max,
    Vector<char16_t, 64, SystemAllocPolicy>* name);

// The tables that were read last, for code that looks one text after the other
// up in them, as a decoder does with each character. All objects with the shape
// of one and its number of elements have the same names. The shapes are weak:
// RuntimeCaches clears the entries before cells can die or move.
struct LastInputTables {
  struct Entry {
    const Shape* shape = nullptr;
    uint32_t elements = 0;
    uint32_t total = 0;
    uint32_t hash = 0;
  };
  Entry entries[4];
  uint8_t next = 0;
};

}  // namespace js

#endif  // vm_InputTable_h
