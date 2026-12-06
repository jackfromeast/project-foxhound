/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "vm/InputObject.h"

#include "gc/Zone.h"
#include "js/friend/TaintInputReport.h"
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
  if (!obj || !obj->is<PlainObject>()) {
    return false;
  }
  if (obj->hasFlag(ObjectFlag::IsUsedAsPrototype) &&
      !obj->hasFlag(ObjectFlag::IsInputObject)) {
    return false;
  }
  if (obj->nonCCWGlobal().maybeGetPrototype(JSProto_Object) == obj) {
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

bool js::MaybeMarkInputObject(JSContext* cx, HandleObject obj,
                              uint32_t attackerSourceMask,
                              const TaintFlow& flow, InputMarkVia via,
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

  if (obj->hasFlag(ObjectFlag::IsInputObject)) {
    if (InputObjectMetadata* entry = table.lookup(obj)) {
      entry->taintSourceMask |= attackerSourceMask;
      if ((attackerSourceMask & kSecretAttackerSourceMask) != 0u) {
        TaintNode* head = entry->representativeFlow.head();
        if (!head ||
            (head->attackerSourceMask() & kSecretAttackerSourceMask) == 0u) {
          entry->representativeFlow = flow;
        }
      }
      return true;
    }
    if (table.count() >= kMaxMarkedObjectsPerZone) {
      zone->noteDroppedZoneMark();
      return true;
    }
    InputObjectMetadata meta;
    meta.markId = inheritedMarkId ? inheritedMarkId
                                  : cx->runtime()->nextInputObjectMarkId();
    meta.taintSourceMask = attackerSourceMask;
    meta.via = via;
    meta.representativeFlow = flow;
    if (!table.put(obj, std::move(meta))) {
      ReportOutOfMemory(cx);
      return false;
    }
    return true;
  }

  if (table.count() >= kMaxMarkedObjectsPerZone) {
    zone->noteDroppedZoneMark();
    return true;
  }

  InputObjectMetadata meta;
  meta.markId = inheritedMarkId ? inheritedMarkId
                                : cx->runtime()->nextInputObjectMarkId();
  meta.taintSourceMask = attackerSourceMask;
  meta.via = via;
  meta.representativeFlow = flow;
  if (!table.put(obj, std::move(meta))) {
    ReportOutOfMemory(cx);
    return false;
  }
  if (!JSObject::setFlag(cx, obj, ObjectFlag::IsInputObject)) {
    table.remove(obj);
    return false;
  }
  return true;
}

bool js::MaybeMarkInputObjectFromStringSlow(JSContext* cx, HandleObject obj,
                                            JSString* str, InputMarkVia via) {
  if (!IsMarkableInputObject(obj)) {
    return true;
  }
  TaintFlow flow;
  uint32_t mask = CollectAttackerSourceMask(str->taint(), &flow);
  if (mask == 0u) {
    return true;
  }
  return MaybeMarkInputObject(cx, obj, mask, flow, via);
}

bool js::MaybeMarkInputObjectFromObjectValue(JSContext* cx, HandleObject obj,
                                             JSObject* valueObj,
                                             InputMarkVia via) {
  if (!IsMarkableInputObject(obj)) {
    return true;
  }
  RootedObject source(cx, valueObj);
  JSObject* unwrapped = UnwrapInputObjectSource(source);
  if (!unwrapped || !unwrapped->hasFlag(ObjectFlag::IsInputObject)) {
    return true;
  }
  const InputObjectMetadata* srcMeta =
      unwrapped->zone()->inputObjectMetadata().lookup(unwrapped);
  if (!srcMeta || srcMeta->taintSourceMask == 0u) {
    return true;
  }
  uint32_t mask = srcMeta->taintSourceMask;
  TaintFlow flow = srcMeta->representativeFlow;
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
  if (!MaybeMarkInputObject(cx, dst, mask, flow, via, markId)) {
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
