/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef vm_WeakObjectTable_h
#define vm_WeakObjectTable_h

#include "mozilla/Assertions.h"

#include <stddef.h>
#include <stdint.h>
#include <utility>

#include "gc/Barrier.h"
#include "gc/Policy.h"
#include "js/AllocPolicy.h"
#include "js/GCHashTable.h"
#include "js/GCVector.h"
#include "js/SweepingAPI.h"
#include "vm/JSObject.h"

class JSTracer;

namespace js {

// What a zone keeps beside some of its objects, for as long as they live. It
// uses UnsafeBarePtr<JSObject*> with manual minor-GC tracking so nursery
// objects remain truly weak without polluting the zone UniqueId table, while
// JS::WeakCache<GCRekeyableHashMap> handles major and compacting GC sweeps.
//
// The file that defines the type of the values also instantiates the table,
// with WeakObjectTable-inl.h.
template <typename ValueT>
class WeakObjectTable {
 public:
  using Map = GCRekeyableHashMap<UnsafeBarePtr<JSObject*>, ValueT,
                                 DefaultHasher<UnsafeBarePtr<JSObject*>>,
                                 SystemAllocPolicy>;

 private:
  struct SweptMap final : public JS::WeakCache<Map> {
    const GCVector<JSObject*, 0, SystemAllocPolicy>& nurseryKeys_;

    SweptMap(JS::Zone* zone,
             const GCVector<JSObject*, 0, SystemAllocPolicy>& nurseryKeys)
        : JS::WeakCache<Map>(zone), nurseryKeys_(nurseryKeys) {}

    size_t traceWeak(JSTracer* trc,
                     JS::detail::WeakCacheBase::NeedsLock needsLock) override;
  };

  GCVector<JSObject*, 0, SystemAllocPolicy> nurseryKeys_;
  SweptMap map_;
  bool nurseryKeysValid_ = true;

 public:
  explicit WeakObjectTable(JS::Zone* zone) : map_(zone, nurseryKeys_) {}

  uint32_t count() const { return map_.get().count(); }
  bool empty() const { return map_.get().empty(); }

  ValueT* lookup(JSObject* obj) {
    auto p = map_.get().lookup(UnsafeBarePtr<JSObject*>(obj));
    return p ? &p->value() : nullptr;
  }

  const ValueT* lookup(JSObject* obj) const {
    auto p = map_.get().lookup(UnsafeBarePtr<JSObject*>(obj));
    return p ? &p->value() : nullptr;
  }

  [[nodiscard]] bool put(JSObject* obj, ValueT&& value) {
    auto existing = map_.get().lookup(UnsafeBarePtr<JSObject*>(obj));
    if (existing) {
      existing->value() = std::move(value);
      return true;
    }
    if (!obj->isTenured() && nurseryKeysValid_) {
      if (!nurseryKeys_.append(obj)) {
        nurseryKeysValid_ = false;
      }
    }
    auto p = map_.get().lookupForAdd(UnsafeBarePtr<JSObject*>(obj));
    MOZ_ASSERT(!p);
    return map_.get().add(p, UnsafeBarePtr<JSObject*>(obj), std::move(value));
  }

  void remove(JSObject* obj) {
    map_.get().remove(UnsafeBarePtr<JSObject*>(obj));
  }

  template <typename Pred>
  void eraseIf(Pred pred) {
    for (auto iter = map_.get().modIter(); !iter.done(); iter.next()) {
      if (pred(iter.get().value())) {
        iter.remove();
      }
    }
  }

  void sweepAfterMinorGC(JSTracer* trc);
};

}  // namespace js

#endif  // vm_WeakObjectTable_h
