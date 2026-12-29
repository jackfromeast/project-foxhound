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

// Of a piece that was written over in part, a rest that is shorter than this
// can be equal by chance.
static constexpr uint32_t kShortestRest = 4;

static constexpr size_t kHashedBlock = 1024;

// About what an entry takes with its place in the table, a piece with its place
// among the others, and the operations of a flow, which live as long as the
// entry.
static constexpr size_t kEntryBytes = 256;
static constexpr size_t kPieceBytes = 96;
static constexpr size_t kFlowBytes = 768;

BufferTaint::BufferTaint(JS::Zone* zone)
    : alloc_(zone), zone_(ZoneAllocator::from(zone)), hashes_(zone) {
  zone_->registerNonGCMemory(this, MemoryUse::TrackedAllocPolicy);
  count(kEntryBytes);
}

BufferTaint::~BufferTaint() {
  clear(0, UINT32_MAX);
  count(0);
  zone_->unregisterNonGCMemory(this, MemoryUse::TrackedAllocPolicy);
}

void BufferTaint::count(size_t bytes) {
  if (bytes > counted_) {
    zone_->incNonGCMemory(this, bytes - counted_,
                          MemoryUse::TrackedAllocPolicy);
  } else if (bytes < counted_) {
    zone_->decNonGCMemory(this, counted_ - bytes, MemoryUse::TrackedAllocPolicy,
                          false);
  }
  counted_ = bytes;
}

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
  count(kEntryBytes + pieces_.size() * kPieceBytes +
        (hasTaint() ? kFlowBytes : 0));
}

SafeStringTaint BufferTaint::taintOf(Bytes bytes, uint32_t offset,
                                     bool* changed) const {
  SafeStringTaint taint;
  *changed = false;
  if (bytes.empty()) {
    return taint;
  }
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

// False for nearly every buffer and every view. Else the table can have dropped
// the entry since.
static bool HasTaintEntry(JSObject* obj) {
  if (auto* buffer = obj->maybeUnwrapIf<ArrayBufferObject>()) {
    return buffer->hasTaintEntry();
  }
  auto* view = obj->maybeUnwrapIf<ArrayBufferViewObject>();
  return view && view->hasTaintEntry();
}

static BufferTaint* LookupTaint(JSObject* owner) {
  if (!owner || !HasTaintEntry(owner)) {
    return nullptr;
  }
  auto* entry = owner->zone()->bufferTaint().lookup(owner);
  return entry ? entry->get() : nullptr;
}

static void TellViews(JSObject* owner) {
  if (owner->is<ArrayBufferObject>()) {
    owner->as<ArrayBufferObject>().setHasTaintedBytes();
  } else {
    owner->as<ArrayBufferViewObject>().noteTaintedBytes();
  }
}

// Gives the entry, or null when it is out of memory.
static BufferTaint* PutTaint(JSObject* owner, UniquePtr<BufferTaint> taint) {
  BufferTaint* entry = taint.get();
  if (!entry || !owner->zone()->bufferTaint().put(owner, std::move(taint))) {
    return nullptr;
  }
  // A view has an entry only for taint, and a buffer also for known bytes.
  if (owner->is<ArrayBufferObject>()) {
    owner->as<ArrayBufferObject>().setHasTaintEntry();
  }
  if (entry->hasTaint() || !owner->is<ArrayBufferObject>()) {
    TellViews(owner);
  }
  return entry;
}

static BufferTaint* PutNewTaint(JSObject* owner) {
  return PutTaint(owner, MakeUnique<BufferTaint>(owner->zone()));
}

// |entry| is that of the owner, or null when it has none.
static void SetTaint(const OwnedBytes& bytes, BufferTaint* entry, size_t offset,
                     size_t length, const StringTaint& taint) {
  if (!entry && taint.hasTaint()) {
    entry = PutNewTaint(bytes.owner);
  }
  if (!entry) {
    return;
  }
  const bool hadTaint = entry->hasTaint();
  entry->replace(bytes.bytes().Subspan(offset, length), bytes.offset + offset,
                 taint);
  if (!hadTaint && entry->hasTaint()) {
    TellViews(bytes.owner);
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
  const OwnedBytes from = FindOwnedBytes(source);
  const OwnedBytes to = FindOwnedBytes(target);
  const BufferTaint* taintFrom = LookupTaint(from.owner);
  BufferTaint* taintTo = LookupTaint(to.owner);
  if (!to.owner || length == 0 || (!taintFrom && !taintTo)) {
    return;
  }
  // Both can be the same object, and then the copy can have written over the
  // bytes that it took. The target has them.
  const BufferTaint::Bytes copied = to.bytes().Subspan(targetOffset, length);
  SafeStringTaint taint;
  if (taintFrom) {
    bool changed;
    taint = taintFrom->taintOf(copied, from.offset + sourceOffset, &changed);
  }
  SetTaint(to, taintTo, targetOffset, length, taint);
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
    SetTaint(found, LookupTaint(found.owner), 0, std::min(length, found.length),
             taint);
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

// Of the few bytes of an array that has no buffer. A short text is encoded in
// some 60 ns, and mozilla::HashBytes() takes a good part of that.
static uint32_t HashOfShortBytes(BufferTaint::Bytes bytes) {
  constexpr size_t kWord = sizeof(uint64_t);
  uint64_t hash = bytes.size();
  const auto add = [&](const uint8_t* from, size_t length) {
    uint64_t word = 0;
    memcpy(&word, from, length);
    hash = (hash ^ word) * 0x9E3779B97F4A7C15;
    hash ^= hash >> 32;
  };
  size_t at = 0;
  for (; at + kWord <= bytes.size(); at += kWord) {
    add(bytes.data() + at, kWord);
  }
  if (at < bytes.size()) {
    // The rest with some bytes in front of it, so that it is a whole word too.
    if (bytes.size() >= kWord) {
      add(bytes.data() + bytes.size() - kWord, kWord);
    } else {
      add(bytes.data(), bytes.size());
    }
  }
  return uint32_t(hash);
}

JS_PUBLIC_API void JS::NoteKnownBytes(JSObject* obj) {
  // First what an encoder gives for a short text.
  if (obj->is<FixedLengthTypedArrayObject>()) {
    auto& array = obj->as<FixedLengthTypedArrayObject>();
    if (!array.hasBuffer()) {
      array.setKnownBytes(
          HashOfShortBytes({static_cast<uint8_t*>(array.dataPointerUnshared()),
                            array.byteLength()}));
      return;
    }
  }
  const OwnedBytes found = FindOwnedBytes(obj);
  if (!found.owner || found.length != found.all.size() ||
      found.length > kMaxKnownBytes ||
      found.owner->is<ArrayBufferViewObject>()) {
    return;
  }
  BufferTaint* entry = LookupTaint(found.owner);
  if (!entry) {
    found.owner->zone()->bufferTaint().makeRoomForOneWithoutTaint();
    entry = PutNewTaint(found.owner);
  }
  if (entry) {
    entry->setKnown(found.all);
  }
}

JS_PUBLIC_API bool JS::AreBytesKnown(JSObject* obj,
                                     const AutoRequireNoGC& nogc) {
  const OwnedBytes found = FindOwnedBytes(obj);
  if (found.owner && found.owner->is<ArrayBufferViewObject>()) {
    auto& view = found.owner->as<ArrayBufferViewObject>();
    return view.hasKnownBytes() &&
           view.hasKnownBytes(HashOfShortBytes(found.all));
  }
  const BufferTaint* entry = LookupTaint(found.owner);
  return entry && entry->isKnown(found.all, found.offset, found.length);
}
