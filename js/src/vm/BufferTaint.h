/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef vm_BufferTaint_h
#define vm_BufferTaint_h

#include "mozilla/Likely.h"
#include "mozilla/Span.h"

#include <map>
#include <stddef.h>
#include <stdint.h>

#include "Taint.h"

#include "gc/ZoneAllocator.h"
#include "js/GCPolicyAPI.h"
#include "js/UniquePtr.h"
#include "js/Vector.h"
#include "vm/WeakObjectTable.h"

namespace js {

class ArrayBufferObject;

// What the browser knows of the bytes of one buffer.
//
// Nobody notices a store into the buffer, neither here nor in compiled code. So
// the bytes of each tainted piece are kept, and who asks for the taint compares
// them: a byte that is another one by now has none.
class BufferTaint {
  struct Piece {
    uint32_t end;
    TaintFlow flow;
    // As they were when they got the taint.
    uint8_t* bytes;
  };
  // By their first byte. They do not overlap.
  std::map<uint32_t, Piece> pieces_;
  ZoneAllocPolicy alloc_;

  // What the zone counts for the entry itself, beside the copies and hashes, so
  // that it collects buffers that are dead before their entries take much
  // memory.
  ZoneAllocator* const zone_;
  size_t counted_ = 0;

  // A hash for each block of a buffer whose bytes are known, and none for any
  // other buffer.
  Vector<uint32_t, 0, ZoneAllocPolicy> hashes_;
  size_t hashedLength_ = 0;

 public:
  using Bytes = mozilla::Span<const uint8_t>;

  explicit BufferTaint(JS::Zone* zone);
  ~BufferTaint();

  BufferTaint(const BufferTaint&) = delete;
  BufferTaint& operator=(const BufferTaint&) = delete;

  // Replaces the taint of |bytes|, which begin at |offset|, by |taint|, whose
  // ranges count |bytes|. Out of memory a piece is left out.
  void replace(Bytes bytes, uint32_t offset, const StringTaint& taint);

  // The taint of |bytes|, which begin at |offset|, and whether one that had
  // taint is another one by now.
  SafeStringTaint taintOf(Bytes bytes, uint32_t offset, bool* changed) const;

  // |all| are all bytes of the buffer.
  void setKnown(Bytes all);
  bool hasTaint() const { return !pieces_.empty(); }
  bool isKnown(Bytes all, size_t offset, size_t length) const;

 private:
  void add(uint32_t begin, uint32_t end, const TaintFlow& flow,
           const uint8_t* bytes);
  void clear(uint32_t begin, uint32_t end);
  void count(size_t bytes);
  // The first piece that ends behind |begin|.
  template <typename Map>
  static auto firstBehind(Map& pieces, uint32_t begin);
};

// Of the buffers that carry ArrayBufferObject::HAS_TAINT_ENTRY, and of typed
// arrays that have no buffer object yet.
class BufferTaintTable : public WeakObjectTable<UniquePtr<BufferTaint>> {
  uint32_t addedWithoutTaint_ = 0;

 public:
  using WeakObjectTable::WeakObjectTable;

  // Nearly all buffers of a page that encodes many texts have no taint, and
  // most of them are dead before the next major GC. So each time that this many
  // were added, those without taint leave. A decoder then looks for the bytes
  // of the ones that live, as for all that code of the page wrote.
  static constexpr uint32_t kMaxAddedWithoutTaint = 1 << 16;
  void makeRoomForOneWithoutTaint();
};

// The functions below take buffers and typed arrays, none of them a wrapper,
// and never GC.

// To be called when the bytes of |from| become those of |to|.
void MoveTaintOfBytes(JSObject* from, JSObject* to);

void CopyTaintOfBytesSlow(JSObject* target, size_t targetOffset,
                          JSObject* source, size_t sourceOffset, size_t length);

// Asks no table, since nearly every page has bytes with taint somewhere. An
// array has its flag beside the one for shared memory, which a copy reads too.
template <typename Target, typename Source>
MOZ_ALWAYS_INLINE bool EitherHasTaintEntry(const Target& target,
                                           const Source& source) {
  return MOZ_UNLIKELY(target->hasTaintEntry() || source->hasTaintEntry());
}

// To be called behind each copy of |length| bytes, from an object into another
// one or within one. The offsets count the bytes that the objects show.
template <typename Target, typename Source>
MOZ_ALWAYS_INLINE void CopyTaintOfBytes(const Target& target,
                                        size_t targetOffset,
                                        const Source& source,
                                        size_t sourceOffset, size_t length) {
  if (EitherHasTaintEntry(target, source)) {
    CopyTaintOfBytesSlow(target, targetOffset, source, sourceOffset, length);
  }
}

bool HasTaintOfBytes(JSObject* obj);

}  // namespace js

namespace JS {

template <>
struct GCPolicy<js::BufferTaint> : public IgnoreGCPolicy<js::BufferTaint> {};

}  // namespace JS

#endif  // vm_BufferTaint_h
