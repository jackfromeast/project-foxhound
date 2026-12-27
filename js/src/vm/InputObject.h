/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef vm_InputObject_h
#define vm_InputObject_h

#include "mozilla/Assertions.h"
#include "mozilla/Likely.h"

#include <stdint.h>
#include <utility>

#include "jstaint.h"
#include "Taint.h"
#include "gc/AllocKind.h"
#include "gc/Barrier.h"
#include "gc/Policy.h"
#include "js/AllocPolicy.h"
#include "js/GCHashTable.h"
#include "js/GCPolicyAPI.h"
#include "js/GCVector.h"
#include "js/RootingAPI.h"
#include "js/SweepingAPI.h"
#include "vm/JSObject.h"
#include "vm/ObjectFlags.h"
#include "vm/StringType.h"

class JSTracer;

namespace js {

// The sources of values that the page keeps itself.
inline constexpr uint32_t kStoredSourceMask =
    AttackerSourceBit("StorageEvent") | AttackerSourceBit("cookieStore.get") |
    AttackerSourceBit("document.cookie") |
    AttackerSourceBit("localStorage.getItem") |
    AttackerSourceBit("sessionStorage.getItem");
static_assert(AttackerSourceBit("StorageEvent") != 0u &&
                  AttackerSourceBit("cookieStore.get") != 0u &&
                  AttackerSourceBit("document.cookie") != 0u &&
                  AttackerSourceBit("localStorage.getItem") != 0u &&
                  AttackerSourceBit("sessionStorage.getItem") != 0u,
              "stored sources must be in kAttackerSources");

// AttackerSourceBit searches a list of names when it is called at run time, so
// code that runs often compares with constants.
inline constexpr uint32_t kReflectionSourceMask =
    AttackerSourceBit("server.reflection");
static_assert(kReflectionSourceMask != 0u);

// A zone marks so many objects that only hold an input as a value, or whose
// names come out of a cookie or the storage, such as the rows of a cache.
inline constexpr uint32_t kMaxMarkedObjectsPerZone = 4096;
// Behind them there is as much room for objects with a key that an attacker can
// have chosen now, such as a parsed query or a message, and for objects with a
// value that a server wrote back: when that is the query as the server parsed it,
// its names have no taint, and only what code asks for in vain tells that it is
// a query.
inline constexpr uint32_t kMaxInputKeyObjectsPerZone =
    kMaxMarkedObjectsPerZone + 16384;

enum class InputMarkVia : uint8_t {
  Key,
  Value,
  JsonParse,
  // As JsonParse, when no name of an object in the text was tainted so far.
  JsonValue,
  ObjectAssign,
  Spread,
  MessageEvent,
  Clone,
  MapKey,
  MapValue,
  SetValue,
  SetCopy,
  Proto,
};

const char* InputMarkViaName(InputMarkVia via);

struct InputObjectMetadata {
  uint64_t markId = 0;
  uint32_t taintSourceMask = 0;
  InputMarkVia via = InputMarkVia::Key;
  // Whether an attacker can have chosen a key. The keys of an object that only
  // holds an input as a value are words of the page.
  bool hasInputKey = false;
  TaintFlow representativeFlow;
};

}  // namespace js

namespace JS {

template <>
struct GCPolicy<js::InputObjectMetadata>
    : public IgnoreGCPolicy<js::InputObjectMetadata> {};

}  // namespace JS

namespace js {

// Per-Zone weak metadata table for objects carrying ObjectFlag::IsInputObject.
// Uses UnsafeBarePtr<JSObject*> with manual minor-GC tracking so nursery
// objects remain truly weak without polluting the zone UniqueId table, while
// JS::WeakCache<GCRekeyableHashMap> handles major and compacting GC sweeps.
class InputObjectMetadataMap {
 public:
  using Map = GCRekeyableHashMap<UnsafeBarePtr<JSObject*>, InputObjectMetadata,
                                 DefaultHasher<UnsafeBarePtr<JSObject*>>,
                                 SystemAllocPolicy>;

 private:
  struct SweptMap final : public JS::WeakCache<Map> {
    const GCVector<JSObject*, 0, SystemAllocPolicy>& nurseryKeys_;

    SweptMap(JS::Zone* zone,
             const GCVector<JSObject*, 0, SystemAllocPolicy>& nurseryKeys)
        : JS::WeakCache<Map>(zone), nurseryKeys_(nurseryKeys) {}

    size_t traceWeak(JSTracer* trc, NeedsLock needsLock) override;
  };

  GCVector<JSObject*, 0, SystemAllocPolicy> nurseryKeys_;
  SweptMap map_;
  bool nurseryKeysValid_ = true;

 public:
  explicit InputObjectMetadataMap(JS::Zone* zone) : map_(zone, nurseryKeys_) {}

  uint32_t count() const { return map_.get().count(); }
  bool empty() const { return map_.get().empty(); }

  InputObjectMetadata* lookup(JSObject* obj) {
    auto p = map_.get().lookup(UnsafeBarePtr<JSObject*>(obj));
    return p ? &p->value() : nullptr;
  }

  const InputObjectMetadata* lookup(JSObject* obj) const {
    auto p = map_.get().lookup(UnsafeBarePtr<JSObject*>(obj));
    return p ? &p->value() : nullptr;
  }

  [[nodiscard]] bool put(JSObject* obj, InputObjectMetadata&& meta) {
    auto existing = map_.get().lookup(UnsafeBarePtr<JSObject*>(obj));
    if (existing) {
      existing->value() = std::move(meta);
      return true;
    }
    if (!obj->isTenured() && nurseryKeysValid_) {
      if (!nurseryKeys_.append(obj)) {
        nurseryKeysValid_ = false;
      }
    }
    auto p = map_.get().lookupForAdd(UnsafeBarePtr<JSObject*>(obj));
    MOZ_ASSERT(!p);
    return map_.get().add(p, UnsafeBarePtr<JSObject*>(obj), std::move(meta));
  }

  void remove(JSObject* obj) {
    map_.get().remove(UnsafeBarePtr<JSObject*>(obj));
  }

  void sweepAfterMinorGC(JSTracer* trc);
};

// Returns true for objects eligible to carry ObjectFlag::IsInputObject:
// PlainObject, MapObject, and SetObject (excluding unmarked prototypes,
// GlobalObject, ArrayObject, ProxyObject, DOM objects, and iterators).
bool IsMarkableInputObject(const JSObject* obj);

// Whether an attacker can have chosen a name of |obj|, which carries a mark.
bool HasInputKey(JSObject* obj);

// Notes the marked object |cur| of a chain of prototypes. Of several |marked|
// becomes the first whose names an attacker can have chosen, or else the first.
template <typename MarkedT>
void NoteInputObjectOfChain(MarkedT& marked, JSObject* cur) {
  MOZ_ASSERT(cur->hasFlag(ObjectFlag::IsInputObject));
  if (!marked || (!HasInputKey(marked) && HasInputKey(cur))) {
    marked = cur;
  }
}

inline JSObject* FindInputObjectOnProtoChain(JSObject* obj) {
  JSObject* marked = nullptr;
  for (JSObject* cur = obj; cur; cur = cur->staticPrototype()) {
    if (MOZ_UNLIKELY(cur->hasFlag(ObjectFlag::IsInputObject))) {
      NoteInputObjectOfChain(marked, cur);
    }
    if (cur->hasDynamicPrototype()) {
      break;
    }
  }
  return marked;
}

inline bool HasInputObjectOnProtoChain(const JSObject* obj) {
  for (const JSObject* cur = obj; cur;) {
    if (MOZ_UNLIKELY(cur->hasFlag(ObjectFlag::IsInputObject))) {
      return true;
    }
    if (cur->hasDynamicPrototype()) {
      return false;
    }
    cur = cur->staticPrototype();
  }
  return false;
}

// Unwraps static wrappers (CCWs) and same-compartment scripted proxies to find
// an underlying marked input object for propagation. Returns nullptr if a
// security wrapper blocks unwrapping.
JSObject* UnwrapInputObjectSource(JSObject* src);

bool MaybeMarkInputObject(JSContext* cx, HandleObject obj,
                          uint32_t attackerSourceMask, const TaintFlow& flow,
                          InputMarkVia via);

bool MaybeMarkInputObjectFromStringSlow(JSContext* cx, HandleObject obj,
                                        JSString* str, InputMarkVia via);

inline bool MaybeMarkInputObjectFromString(JSContext* cx, HandleObject obj,
                                           JSString* str, InputMarkVia via) {
  if (MOZ_LIKELY(!InputObjectsEnabled() || !str || !str->isTainted())) {
    return true;
  }
  return MaybeMarkInputObjectFromStringSlow(cx, obj, str, via);
}

inline bool MaybeMarkInputObjectFromValue(JSContext* cx, HandleObject obj,
                                          const Value& v, InputMarkVia via) {
  if (MOZ_LIKELY(!InputObjectsEnabled() || !v.isString())) {
    return true;
  }
  return MaybeMarkInputObjectFromString(cx, obj, v.toString(), via);
}

// Adds the sources |found| of a flow. |flow| stays the first one, or the first
// of a secret, which no record shows.
inline void AccumulateInputFlow(uint32_t found, const TaintFlow& candidate,
                                uint32_t* mask, TaintFlow* flow) {
  if (found == 0u) {
    return;
  }
  *mask |= found;
  if (!flow->head() ||
      ((found & kSecretAttackerSourceMask) != 0u &&
       (flow->head()->attackerSourceMask() & kSecretAttackerSourceMask) ==
           0u)) {
    *flow = candidate;
  }
}

inline void AccumulateInputTaint(const StringTaint& taint, uint32_t* mask,
                                 TaintFlow* flow) {
  if (MOZ_UNLIKELY(taint.hasTaint())) {
    TaintFlow candidate;
    AccumulateInputFlow(CollectAttackerSourceMask(taint, &candidate), candidate,
                        mask, flow);
  }
}

inline void AccumulateInputObjectTaint(const Value& v, uint32_t* mask,
                                       TaintFlow* flow) {
  if (v.isString()) {
    AccumulateInputTaint(v.toString()->taint(), mask, flow);
  }
}

bool PropagateInputObjectMark(JSContext* cx, HandleObject dst, HandleObject src,
                              InputMarkVia via,
                              bool adoptSourceIdentity = false);

TaintFlow SyntheticFlowForAttackerMask(uint32_t mask);

// The flow that the keys of |obj| carry, if they carry one. An enumeration
// gives its name and extends the flow once, since all of its keys share it.
bool LookupInputKeyFlow(JSObject* obj, TaintFlow* outFlow,
                        const char* opName = nullptr);

// The flow of a cookie that |obj| got as a key or a value, if it got one. What
// it holds now can be a number out of that cookie, which carries no taint.
void LookupCookieFlow(JSObject* obj, TaintFlow* outFlow);

// Whether |value| is a text that came out of a cookie, which no record shows.
inline bool IsCookieText(const Value& value) {
  return MOZ_UNLIKELY(value.isString() && value.toString()->isTainted()) &&
         (CollectAttackerSourceMask(value.toString()->taint()) &
          kSecretAttackerSourceMask) != 0u;
}

JSLinearString* CloneAndTaintKey(JSContext* cx, Handle<JSLinearString*> key,
                                 const TaintFlow& flow,
                                 gc::Heap heap = gc::Heap::Default);

bool ToPropertyKeyAndExtractTaint(JSContext* cx, HandleValue argument,
                                  MutableHandleId id, uint32_t* outMask,
                                  TaintFlow* outFlow);

inline bool MaybeMarkInputObjectOnReceiver(JSContext* cx, HandleValue receiver,
                                           uint32_t mask, const TaintFlow& flow,
                                           InputMarkVia via) {
  if (MOZ_LIKELY(mask == 0u) || !receiver.isObject()) {
    return true;
  }
  RootedObject recvObj(cx, &receiver.toObject());
  return MaybeMarkInputObject(cx, recvObj, mask, flow, via);
}

}  // namespace js

#endif /* vm_InputObject_h */
