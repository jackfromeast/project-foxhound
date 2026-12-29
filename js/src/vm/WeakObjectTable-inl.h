/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef vm_WeakObjectTable_inl_h
#define vm_WeakObjectTable_inl_h

#include "vm/WeakObjectTable.h"

#include "vm/JSContext.h"
#include "vm/Runtime.h"

#include "gc/Marking-inl.h"

namespace js {

template <typename ValueT>
size_t WeakObjectTable<ValueT>::SweptMap::traceWeak(
    JSTracer* trc, JS::detail::WeakCacheBase::NeedsLock needsLock) {
  // IncrementalSweepWeakCache runs on GCParallelTask helper threads where
  // TlsContext is null and MainThreadData<Nursery>::ref() would dereference it.
  MOZ_ASSERT_IF(CurrentThreadCanAccessRuntime(trc->runtime()) &&
                    trc->runtime()->gc.nursery().isEmpty(),
                nurseryKeys_.empty());
  return JS::WeakCache<Map>::traceWeak(trc, needsLock);
}

template <typename ValueT>
void WeakObjectTable<ValueT>::sweepAfterMinorGC(JSTracer* trc) {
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
      if (!TraceManuallyBarrieredWeakEdge(trc, &key, "WeakObjectTable key")) {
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
    if (!TraceManuallyBarrieredWeakEdge(trc, &key, "WeakObjectTable key")) {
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

}  // namespace js

#endif  // vm_WeakObjectTable_inl_h
