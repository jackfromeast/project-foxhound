/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "vm/InputObject.h"

#include <string>

#include "builtin/MapObject.h"
#include "gc/Zone.h"
#include "js/friend/TaintInputReport.h"
#include "js/StableStringChars.h"
#include "js/Wrapper.h"
#include "proxy/ScriptedProxyHandler.h"
#include "vm/GlobalObject.h"
#include "vm/JSContext.h"
#include "vm/PlainObject.h"
#include "vm/ProxyObject.h"
#include "vm/Realm.h"
#include "vm/Runtime.h"

#include "gc/Marking-inl.h"
#include "vm/JSObject-inl.h"

using namespace js;

const char* js::InputMarkViaName(InputMarkVia via) {
  switch (via) {
    case InputMarkVia::Key:
      return "key";
    case InputMarkVia::Value:
      return "value";
    case InputMarkVia::JsonParse:
    case InputMarkVia::JsonValue:
      return "json";
    case InputMarkVia::ObjectAssign:
      return "assign";
    case InputMarkVia::Spread:
      return "spread";
    case InputMarkVia::MessageEvent:
      return "message";
    case InputMarkVia::Clone:
      return "clone";
    case InputMarkVia::MapKey:
    case InputMarkVia::MapValue:
      return "map";
    case InputMarkVia::SetValue:
    case InputMarkVia::SetCopy:
      return "set";
    case InputMarkVia::Proto:
      return "proto";
  }
  return "key";
}

size_t InputObjectMetadataMap::SweptMap::traceWeak(JSTracer* trc,
                                                   NeedsLock needsLock) {
  // IncrementalSweepWeakCache runs on GCParallelTask helper threads where
  // TlsContext is null and MainThreadData<Nursery>::ref() would dereference it.
  MOZ_ASSERT_IF(CurrentThreadCanAccessRuntime(trc->runtime()) &&
                    trc->runtime()->gc.nursery().isEmpty(),
                nurseryKeys_.empty());
  return JS::WeakCache<Map>::traceWeak(trc, needsLock);
}

void InputObjectMetadataMap::sweepAfterMinorGC(JSTracer* trc) {
  if (map_.get().empty()) {
    nurseryKeys_.clear();
    nurseryKeysValid_ = true;
    return;
  }

  if (nurseryKeysValid_) {
    nurseryKeys_.mutableEraseIf([this, trc](JSObject*& key) {
      auto p = map_.get().lookup(UnsafeBarePtr<JSObject*>(key));
      if (!p) {
        return true;
      }
      JSObject* prior = key;
      if (!TraceManuallyBarrieredWeakEdge(trc, &key,
                                          "InputObjectMetadataMap key")) {
        map_.get().remove(p);
        return true;
      }
      map_.get().rekeyIfMoved(UnsafeBarePtr<JSObject*>(prior),
                              UnsafeBarePtr<JSObject*>(key));
      return key->isTenured();
    });
    return;
  }

  nurseryKeys_.clear();
  bool rebuilt = true;
  for (auto iter = map_.get().modIter(); !iter.done(); iter.next()) {
    JSObject* key = iter.get().key().unbarrieredGet();
    if (key->isTenured()) {
      continue;
    }
    JSObject* prior = key;
    if (!TraceManuallyBarrieredWeakEdge(trc, &key,
                                        "InputObjectMetadataMap key")) {
      iter.remove();
      continue;
    }
    if (key != prior) {
      iter.rekey(UnsafeBarePtr<JSObject*>(key));
    }
    if (!key->isTenured() && rebuilt) {
      if (!nurseryKeys_.append(key)) {
        rebuilt = false;
        nurseryKeys_.clear();
      }
    }
  }
  nurseryKeysValid_ = rebuilt;
}

bool js::IsMarkableInputObject(const JSObject* obj) {
  if (!obj) {
    return false;
  }
  if (!obj->is<PlainObject>() && !obj->is<MapObject>() &&
      !obj->is<SetObject>()) {
    return false;
  }
  if (obj->hasFlag(ObjectFlag::IsUsedAsPrototype) &&
      !obj->hasFlag(ObjectFlag::IsInputObject)) {
    return false;
  }
  if (obj->is<PlainObject>() &&
      obj->nonCCWGlobal().maybeGetPrototype(JSProto_Object) == obj) {
    return false;
  }
  return true;
}

JSObject* js::UnwrapInputObjectSource(JSObject* src) {
  JSObject* cur = src;
  for (unsigned depth = 0; depth < 8 && cur; depth++) {
    JSObject* unwrapped = CheckedUnwrapStatic(cur);
    if (!unwrapped) {
      return nullptr;
    }
    cur = unwrapped;
    if (!IsScriptedProxy(cur)) {
      return cur;
    }
    JSObject* target = cur->as<ProxyObject>().target();
    if (!target || target->compartment() != cur->compartment()) {
      return cur;
    }
    cur = target;
  }
  return cur;
}

// Whether a mark says that an attacker can have chosen a key. A copy has the
// keys of its source (PropagateInputObjectMark).
static bool IsOfInputKey(InputMarkVia via) {
  switch (via) {
    case InputMarkVia::Key:
    case InputMarkVia::JsonParse:
    case InputMarkVia::MessageEvent:
    case InputMarkVia::Clone:
    case InputMarkVia::MapKey:
    case InputMarkVia::SetValue:
      return true;
    default:
      return false;
  }
}

// Marks |obj|, with a mark ID of its own or that of the object that it is a
// copy of. |ofKey| says whether an attacker can have chosen a key.
static bool MarkInputObject(JSContext* cx, HandleObject obj,
                            uint32_t attackerSourceMask, const TaintFlow& flow,
                            InputMarkVia via, bool ofKey,
                            uint64_t inheritedMarkId) {
  if (!InputObjectsEnabled() || attackerSourceMask == 0u) {
    return true;
  }
  MOZ_ASSERT(cx->compartment() == obj->compartment());
  if (!IsMarkableInputObject(obj)) {
    return true;
  }
  if (obj->nonCCWRealm()->isSystem()) {
    return true;
  }

  JS::Zone* zone = obj->zone();
  InputObjectMetadataMap& table = zone->inputObjectMetadata();
  const bool wasMarked = obj->hasFlag(ObjectFlag::IsInputObject);
  if (InputObjectMetadata* entry = wasMarked ? table.lookup(obj) : nullptr) {
    entry->taintSourceMask |= attackerSourceMask;
    // The keys take the flow, so that of a value makes room for that of a key.
    if (ofKey && !entry->hasInputKey) {
      entry->hasInputKey = true;
      entry->representativeFlow = flow;
    } else if (ofKey == entry->hasInputKey &&
               (attackerSourceMask & kSecretAttackerSourceMask) != 0u) {
      TaintNode* head = entry->representativeFlow.head();
      if (!head ||
          (head->attackerSourceMask() & kSecretAttackerSourceMask) == 0u) {
        entry->representativeFlow = flow;
      }
    }
    return true;
  }
  const bool canBeQuery =
      (ofKey && (attackerSourceMask & ~kStoredSourceMask) != 0u) ||
      (attackerSourceMask & AttackerSourceBit("server.reflection")) != 0u;
  if (table.count() >=
      (canBeQuery ? kMaxInputKeyObjectsPerZone : kMaxMarkedObjectsPerZone)) {
    zone->noteDroppedZoneMark();
    return true;
  }

  InputObjectMetadata meta;
  meta.markId = inheritedMarkId ? inheritedMarkId
                                : cx->runtime()->nextInputObjectMarkId();
  meta.taintSourceMask = attackerSourceMask;
  meta.via = via;
  meta.hasInputKey = ofKey;
  meta.representativeFlow = flow;
  if (!table.put(obj, std::move(meta))) {
    ReportOutOfMemory(cx);
    return false;
  }
  if (!wasMarked && !JSObject::setFlag(cx, obj, ObjectFlag::IsInputObject)) {
    table.remove(obj);
    return false;
  }
  return true;
}

bool js::MaybeMarkInputObject(JSContext* cx, HandleObject obj,
                              uint32_t attackerSourceMask,
                              const TaintFlow& flow, InputMarkVia via) {
  return MarkInputObject(cx, obj, attackerSourceMask, flow, via,
                         IsOfInputKey(via), 0);
}

// Whether |obj| has the two names of the result of an iterator and no other.
static bool IsIteratorResult(JSContext* cx, JSObject* obj) {
  if (!obj->is<PlainObject>()) {
    return false;
  }
  NativeShape* shape = obj->as<PlainObject>().shape();
  if (shape->isDictionary() || shape->propMapLength() != 2 ||
      shape->propMap()->hasPrevious()) {
    return false;
  }
  ShapePropertyIter<NoGC> iter(shape);
  const PropertyKey last = iter->key();
  iter++;
  const PropertyKey first = iter->key();
  const PropertyKey value = NameToId(cx->names().value);
  const PropertyKey done = NameToId(cx->names().done);
  return (first == value && last == done) || (first == done && last == value);
}

bool js::MaybeMarkInputObjectFromStringSlow(JSContext* cx, HandleObject obj,
                                            JSString* str, InputMarkVia via) {
  if (!IsMarkableInputObject(obj)) {
    return true;
  }
  // A loop over a tainted text makes one for each character. Code asks it for
  // these two names only, so a mark would tell nothing.
  if (via == InputMarkVia::Value && IsIteratorResult(cx, obj)) {
    return true;
  }
  TaintFlow flow;
  uint32_t mask = CollectAttackerSourceMask(str->taint(), &flow);
  if (mask == 0u) {
    return true;
  }
  return MaybeMarkInputObject(cx, obj, mask, flow, via);
}

bool js::PropagateInputObjectMark(JSContext* cx, HandleObject dst,
                                  HandleObject src, InputMarkVia via,
                                  bool adoptSourceIdentity) {
  if (MOZ_LIKELY(!InputObjectsEnabled()) || !dst || !src) {
    return true;
  }
  JSObject* unwrapped = UnwrapInputObjectSource(src);
  if (!unwrapped || !unwrapped->hasFlag(ObjectFlag::IsInputObject)) {
    return true;
  }
  const InputObjectMetadata* srcMeta =
      unwrapped->zone()->inputObjectMetadata().lookup(unwrapped);
  if (!srcMeta || srcMeta->taintSourceMask == 0u) {
    return true;
  }
  uint32_t mask = srcMeta->taintSourceMask;
  uint64_t markId = srcMeta->markId;
  TaintFlow flow = srcMeta->representativeFlow;
  const bool sameObject = unwrapped == dst.get();
  if (!MarkInputObject(cx, dst, mask, flow, via, srcMeta->hasInputKey,
                       markId)) {
    return false;
  }
  if (adoptSourceIdentity && !sameObject) {
    if (InputObjectMetadata* dstMeta =
            dst->zone()->inputObjectMetadata().lookup(dst)) {
      dstMeta->markId = markId;
      dstMeta->via = via;
    }
  }
  return true;
}

TaintFlow js::SyntheticFlowForAttackerMask(uint32_t mask) {
  uint32_t valid = mask & kValidAttackerSourceMask;
  if (valid == 0u) {
    return TaintFlow();
  }
  uint32_t preferred = valid & kSecretAttackerSourceMask;
  uint32_t pick = preferred ? preferred : valid;
  for (size_t i = 0; i < std::size(kAttackerSources); i++) {
    if ((pick & (uint32_t{1} << i)) != 0u) {
      std::string name(kAttackerSources[i]);
      TaintOperation op(name.c_str());
      op.setSource();
      return TaintFlow(op);
    }
  }
  return TaintFlow();
}

bool js::HasInputKey(JSObject* obj) {
  const InputObjectMetadata* meta =
      obj->zone()->inputObjectMetadata().lookup(obj);
  return meta && meta->hasInputKey;
}

bool js::LookupInputKeyFlow(JSObject* obj, TaintFlow* outFlow) {
  if (MOZ_LIKELY(!InputObjectsEnabled()) || !obj) {
    return false;
  }
  JSObject* unwrapped = UnwrapInputObjectSource(obj);
  if (!unwrapped || !unwrapped->hasFlag(ObjectFlag::IsInputObject)) {
    return false;
  }
  const InputObjectMetadata* meta =
      unwrapped->zone()->inputObjectMetadata().lookup(unwrapped);
  if (!meta || !meta->hasInputKey || meta->taintSourceMask == 0u) {
    return false;
  }
  if (meta->representativeFlow.head()) {
    *outFlow = meta->representativeFlow;
  } else {
    *outFlow = SyntheticFlowForAttackerMask(meta->taintSourceMask);
  }
  return outFlow->head() != nullptr;
}

void js::LookupCookieFlow(JSObject* obj, TaintFlow* outFlow) {
  if (MOZ_LIKELY(!InputObjectsEnabled())) {
    return;
  }
  JSObject* unwrapped = UnwrapInputObjectSource(obj);
  if (!unwrapped || !unwrapped->hasFlag(ObjectFlag::IsInputObject)) {
    return;
  }
  const InputObjectMetadata* meta =
      unwrapped->zone()->inputObjectMetadata().lookup(unwrapped);
  if (!meta || (meta->taintSourceMask & kSecretAttackerSourceMask) == 0u) {
    return;
  }
  // The flow of the mark can be that of a key out of another source.
  const TaintNode* head = meta->representativeFlow.head();
  *outFlow = head && (head->attackerSourceMask() & kSecretAttackerSourceMask)
                 ? meta->representativeFlow
                 : SyntheticFlowForAttackerMask(meta->taintSourceMask);
}

JSLinearString* js::CloneAndTaintKey(JSContext* cx, Handle<JSLinearString*> key,
                                     const TaintFlow& flow, const char* opName,
                                     gc::Heap heap) {
  // NewStringCopyN(len=0) returns permanent atom cx->emptyString(), and
  // JSString::setTaint forbids empty strings.
  if (!InputObjectsEnabled() || !key || key->length() == 0 || !flow.head()) {
    return key;
  }
  JS::AutoStableStringChars stableChars(cx);
  if (!stableChars.init(cx, key)) {
    return nullptr;
  }
  JSLinearString* copy = nullptr;
  if (stableChars.isLatin1()) {
    copy = NewStringCopyN<CanGC>(cx, stableChars.latin1Chars(),
                                 stableChars.length(), heap);
  } else {
    copy = NewStringCopyN<CanGC>(cx, stableChars.twoByteChars(),
                                 stableChars.length(), heap);
  }
  if (!copy) {
    return nullptr;
  }
  MOZ_ASSERT(!copy->isAtom());
  SafeStringTaint taint(TaintFlow::extend(flow, TaintOperation(opName)),
                        copy->length());
  copy->setTaint(cx, taint);
  return copy;
}

uint32_t JS::TakeDroppedZoneMarkCount(JS::Zone* zone) {
  if (!zone) {
    return 0;
  }
  return zone->takeDroppedZoneMarkCount();
}

bool js::ToPropertyKeyAndExtractTaint(JSContext* cx, HandleValue argument,
                                      MutableHandleId id, uint32_t* outMask,
                                      TaintFlow* outFlow) {
  *outMask = 0u;
  if (MOZ_LIKELY(!InputObjectsEnabled())) {
    return ToPropertyKey(cx, argument, id);
  }
  if (argument.isPrimitive()) {
    if (argument.isString() && argument.toString()->isTainted()) {
      *outMask =
          CollectAttackerSourceMask(argument.toString()->taint(), outFlow);
    }
    return PrimitiveValueToId<CanGC>(cx, argument, id);
  }
  RootedValue prim(cx, argument);
  if (!ToPrimitiveSlow(cx, JSTYPE_STRING, &prim)) {
    return false;
  }
  if (prim.isString() && prim.toString()->isTainted()) {
    *outMask = CollectAttackerSourceMask(prim.toString()->taint(), outFlow);
  }
  return PrimitiveValueToId<CanGC>(cx, prim, id);
}
