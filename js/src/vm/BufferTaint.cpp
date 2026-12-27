/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "js/friend/BufferTaint.h"
#include "vm/BufferTaint.h"

#include "mozilla/HashFunctions.h"

#include <algorithm>
#include <iterator>
#include <string.h>

#include "builtin/DataViewObject.h"
#include "gc/Zone.h"
#include "vm/ArrayBufferObject.h"
#include "vm/ArrayBufferViewObject.h"
#include "vm/JSContext.h"
#include "vm/TypedArrayObject.h"

#include "vm/JSObject-inl.h"
#include "vm/WeakObjectTable-inl.h"

using namespace js;

template class js::WeakObjectTable<UniquePtr<BufferTaint>>;

mozilla::Atomic<bool, mozilla::Relaxed> js::BytesEverHadTaint(false);

// Of a piece that was written over in part, a rest that is shorter than this
// can be equal by chance.
static constexpr uint32_t kShortestRest = 4;

static constexpr size_t kHashedBlock = 1024;

BufferTaint::~BufferTaint() { clear(0, UINT32_MAX); }

template <typename Map>
auto BufferTaint::firstBehind(Map& pieces, uint32_t begin) {
  auto piece = pieces.upper_bound(begin);
  if (piece != pieces.begin() && std::prev(piece)->second.end > begin) {
    piece--;
  }
  return piece;
}

void BufferTaint::add(uint32_t begin, uint32_t end, const TaintFlow& flow,
                      const uint8_t* bytes) {
  uint8_t* copy = alloc_.maybe_pod_malloc<uint8_t>(end - begin);
  if (copy) {
    memcpy(copy, bytes, end - begin);
    pieces_.insert_or_assign(begin, Piece{end, flow, copy});
  }
}

void BufferTaint::clear(uint32_t begin, uint32_t end) {
  auto next = firstBehind(pieces_, begin);
  while (next != pieces_.end() && next->first < end) {
    const uint32_t first = next->first;
    const Piece piece = next->second;
    next = pieces_.erase(next);
    if (first < begin) {
      add(first, begin, piece.flow, piece.bytes);
    }
    if (piece.end > end) {
      add(end, piece.end, piece.flow, piece.bytes + (end - first));
    }
    alloc_.free_(piece.bytes, piece.end - first);
  }
}

void BufferTaint::replace(Bytes bytes, uint32_t offset,
                          const StringTaint& taint) {
  if (bytes.empty()) {
    return;
  }
  clear(offset, offset + bytes.size());
  for (const TaintRange& range : taint) {
    const uint32_t end = std::min<uint32_t>(range.end(), bytes.size());
    if (range.begin() < end) {
      add(offset + range.begin(), offset + end, range.flow(),
          bytes.data() + range.begin());
    }
  }
}

SafeStringTaint BufferTaint::taintOf(Bytes bytes, uint32_t offset,
                                     bool* changed) const {
  SafeStringTaint taint;
  *changed = false;
  const uint32_t last = offset + bytes.size();
  for (auto next = firstBehind(pieces_, offset);
       next != pieces_.end() && next->first < last; next++) {
    const Piece& piece = next->second;
    const uint32_t begin = std::max(next->first, offset);
    const uint32_t end = std::min(piece.end, last);
    const uint8_t* was = piece.bytes + (begin - next->first);
    const uint8_t* is = bytes.data() + (begin - offset);
    const auto append = [&](uint32_t from, uint32_t to) {
      taint.append(
          TaintRange(begin - offset + from, begin - offset + to, piece.flow));
    };
    const uint32_t length = end - begin;
    if (memcmp(was, is, length) == 0) {
      append(0, length);
      continue;
    }
    *changed = true;
    for (uint32_t from = 0, i = 0; i <= length; i++) {
      if (i < length && was[i] == is[i]) {
        continue;
      }
      if (i - from >= kShortestRest) {
        append(from, i);
      }
      from = i + 1;
    }
  }
  return taint;
}

static uint32_t HashOfBlock(BufferTaint::Bytes all, size_t block) {
  const size_t begin = block * kHashedBlock;
  return mozilla::HashBytes(all.data() + begin,
                            std::min(kHashedBlock, all.size() - begin));
}

void BufferTaint::setKnown(Bytes all) {
  hashes_.clear();
  hashedLength_ = all.size();
  for (size_t block = 0; block * kHashedBlock < all.size(); block++) {
    if (!hashes_.append(HashOfBlock(all, block))) {
      hashes_.clear();
      return;
    }
  }
}

bool BufferTaint::isKnown(Bytes all, size_t offset, size_t length) const {
  if (hashes_.empty() || all.size() != hashedLength_ || length == 0) {
    return false;
  }
  for (size_t block = offset / kHashedBlock;
       block * kHashedBlock < offset + length; block++) {
    if (HashOfBlock(all, block) != hashes_[block]) {
      return false;
    }
  }
  return true;
}

namespace {

// The bytes that a buffer or a view shows, and all bytes of the object that
// holds them. The table knows them by that one.
struct OwnedBytes {
  // A buffer, or a typed array that has no buffer object yet.
  JSObject* owner = nullptr;
  BufferTaint::Bytes all;
  size_t offset = 0;
  size_t length = 0;

  BufferTaint::Bytes bytes() const { return all.Subspan(offset, length); }
};

}  // namespace

static OwnedBytes FindOwnedBytes(JSObject* obj) {
  OwnedBytes found;
  ArrayBufferObject* buffer = obj->maybeUnwrapIf<ArrayBufferObject>();
  if (buffer) {
    found.length = buffer->byteLength();
  } else if (auto* view = obj->maybeUnwrapIf<ArrayBufferViewObject>()) {
    if (view->isSharedMemory()) {
      return found;
    }
    found.length = view->is<DataViewObject>()
                       ? view->as<DataViewObject>().byteLength().valueOr(0)
                       : view->as<TypedArrayObject>().byteLength().valueOr(0);
    if (!view->hasBuffer()) {
      if (found.length <= UINT32_MAX) {
        found.owner = view;
        found.all = {static_cast<uint8_t*>(view->dataPointerUnshared()),
                     found.length};
      }
      return found;
    }
    buffer = view->bufferUnshared();
    found.offset = view->byteOffset().valueOr(0);
  }
  // The ranges of taint count 32 bits.
  if (buffer && found.offset + found.length <= UINT32_MAX) {
    found.owner = buffer;
    found.all = {buffer->dataPointer(), buffer->byteLength()};
  }
  return found;
}

// Null for nearly every buffer, and then without a look into the table.
static BufferTaint* LookupTaint(JSObject* owner) {
  if (!owner || !BytesEverHadTaint) {
    return nullptr;
  }
  BufferTaintTable& table = owner->zone()->bufferTaint();
  if (owner->is<ArrayBufferObject>()
          ? !owner->as<ArrayBufferObject>().hasTaintEntry()
          : table.empty()) {
    return nullptr;
  }
  auto* entry = table.lookup(owner);
  return entry ? entry->get() : nullptr;
}

static void PutTaint(JSObject* owner, UniquePtr<BufferTaint> taint) {
  BytesEverHadTaint = true;
  if (taint && owner->zone()->bufferTaint().put(owner, std::move(taint)) &&
      owner->is<ArrayBufferObject>()) {
    owner->as<ArrayBufferObject>().setHasTaintEntry();
  }
}

// Null when it is out of memory.
static BufferTaint* EnsureTaint(JSObject* owner) {
  if (!LookupTaint(owner)) {
    PutTaint(owner, MakeUnique<BufferTaint>(owner->zone()));
  }
  return LookupTaint(owner);
}

static void SetTaint(const OwnedBytes& bytes, size_t offset, size_t length,
                     const StringTaint& taint) {
  if (taint.hasTaint() || LookupTaint(bytes.owner)) {
    if (BufferTaint* entry = EnsureTaint(bytes.owner)) {
      entry->replace(bytes.bytes().Subspan(offset, length),
                     bytes.offset + offset, taint);
    }
  }
}

void js::MoveTaintOfBytes(JSObject* from, JSObject* to) {
  if (LookupTaint(from)) {
    BufferTaintTable& table = from->zone()->bufferTaint();
    UniquePtr<BufferTaint> taint = std::move(*table.lookup(from));
    table.remove(from);
    PutTaint(to, std::move(taint));
  }
}

void js::CopyTaintOfBytesSlow(JSObject* target, size_t targetOffset,
                              JSObject* source, size_t sourceOffset,
                              size_t length) {
  if (source->zone()->bufferTaint().empty() &&
      target->zone()->bufferTaint().empty()) {
    return;
  }
  const OwnedBytes from = FindOwnedBytes(source);
  const OwnedBytes to = FindOwnedBytes(target);
  const BufferTaint* taintFrom = LookupTaint(from.owner);
  if (!to.owner || length == 0 || !(taintFrom || LookupTaint(to.owner))) {
    return;
  }
  // Both can be the same object, and then the copy can have written over the
  // bytes that it took. The target has them.
  const BufferTaint::Bytes copied = to.bytes().Subspan(targetOffset, length);
  SafeStringTaint taint;
  bool isKnown = false;
  if (taintFrom) {
    bool changed;
    taint = taintFrom->taintOf(copied, from.offset + sourceOffset, &changed);
    isKnown = from.owner != to.owner && length == to.all.size() &&
              taintFrom->isKnown(from.all, from.offset + sourceOffset, length);
  }
  SetTaint(to, targetOffset, length, taint);
  if (isKnown) {
    JS::NoteKnownBytes(to.owner);
  }
}

bool js::HasTaintOfBytes(JSObject* obj) {
  JS::AutoCheckCannotGC nogc;
  bool changed;
  return JS::GetTaintOfBytes(obj, &changed, nogc).hasTaint();
}

JS_PUBLIC_API void JS::SetTaintOfBytes(JSObject* obj, size_t length,
                                       const StringTaint& taint) {
  const OwnedBytes found = FindOwnedBytes(obj);
  if (found.owner) {
    SetTaint(found, 0, std::min(length, found.length), taint);
  }
}

JS_PUBLIC_API SafeStringTaint JS::GetTaintOfBytes(JSObject* obj, bool* changed,
                                                  const AutoRequireNoGC& nogc) {
  *changed = false;
  const OwnedBytes found = FindOwnedBytes(obj);
  const BufferTaint* entry = LookupTaint(found.owner);
  return entry ? entry->taintOf(found.bytes(), found.offset, changed)
               : SafeStringTaint();
}

void BufferTaintTable::makeRoomForOneWithoutTaint() {
  if (++addedWithoutTaint_ > kMaxAddedWithoutTaint) {
    eraseIf([](const auto& entry) { return !entry->hasTaint(); });
    addedWithoutTaint_ = 1;
  }
}

JS_PUBLIC_API void JS::NoteKnownBytes(JSObject* obj) {
  const OwnedBytes found = FindOwnedBytes(obj);
  if (!found.owner || found.length != found.all.size() ||
      found.length > kMaxKnownBytes) {
    return;
  }
  if (!LookupTaint(found.owner)) {
    found.owner->zone()->bufferTaint().makeRoomForOneWithoutTaint();
  }
  if (BufferTaint* entry = EnsureTaint(found.owner)) {
    entry->setKnown(found.all);
  }
}

JS_PUBLIC_API bool JS::AreBytesKnown(JSObject* obj,
                                     const AutoRequireNoGC& nogc) {
  const OwnedBytes found = FindOwnedBytes(obj);
  const BufferTaint* entry = LookupTaint(found.owner);
  return entry && entry->isKnown(found.all, found.offset, found.length);
}
