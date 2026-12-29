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
    // As they were when they got the taint. Null in a long part of a message.
    uint8_t* bytes = nullptr;
    // There a hash of each block in place of that, from the one that has the
    // first byte to the one that has the last. The blocks begin at |grid|, and
    // the last one ends at |gridEnd| at the latest.
    uint32_t* hashes = nullptr;
    uint32_t grid = 0;
    uint32_t gridEnd = 0;
    uint32_t blocks() const;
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
  // ranges count them. Out of memory a piece is left out. Of a long part of a
  // message no copy is kept.
  void replace(Bytes bytes, uint32_t offset, const StringTaint& taint,
               bool ofMessage);

  // The taint of |length| bytes of |all|, which begin at |offset|, whether one
  // that had taint is another one by now, and whether a long part of a message
  // is among them.
  SafeStringTaint taintOf(Bytes all, uint32_t offset, uint32_t length,
                          bool* changed, bool* ofMessage) const;

  // Adds |flow| to the taint of a whole message that was marked before. Returns
  // false when there is any other taint.
  bool markMessageAgain(uint32_t length, const TaintFlow& flow);

  // |all| are all bytes of the buffer.
  void setKnown(Bytes all);
  bool hasTaint() const { return !pieces_.empty(); }
  bool isKnown(Bytes all, size_t offset, size_t length) const;

 private:
  void add(uint32_t begin, uint32_t end, const TaintFlow& flow,
           const uint8_t* bytes);
  void addHashed(uint32_t begin, uint32_t end, const TaintFlow& flow,
                 const uint8_t* bytes);
  // A part of |piece|, which begins at |first|.
  void addPart(const Piece& piece, uint32_t first, uint32_t begin,
               uint32_t end);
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

// The taint of |length| bytes that are copied. It is taken before the copy when
// the target can be the same buffer. The offsets count the bytes that the
// objects show.
class MOZ_STACK_CLASS TaintOfCopy {
  SafeStringTaint taint_;
  size_t length_;
  bool ofMessage_ = false;

 public:
  TaintOfCopy(JSObject* source, size_t offset, size_t length);
  void giveTo(JSObject* target, size_t offset);
};

// Asks no table, since nearly every page has bytes with taint somewhere. An
// array has its flag beside the one for shared memory, which a copy reads too.
template <typename Target, typename Source>
MOZ_ALWAYS_INLINE bool EitherHasTaintEntry(const Target& target,
                                           const Source& source) {
  return MOZ_UNLIKELY(target->hasTaintEntry() || source->hasTaintEntry());
}

// A function of its own, so that a copy of plain bytes needs no room for taint.
void CopyTaintOfBytesSlow(JSObject* target, size_t targetOffset,
                          JSObject* source, size_t sourceOffset, size_t length);

// To be called behind each copy of |length| bytes into another buffer.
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

// The bytes that |obj| shows.
mozilla::Span<const uint8_t> SpanOfBytes(JSObject* obj);

// The object that the table knows the bytes of |obj| by. Null when it has none,
// or shared ones.
JSObject* OwnerOfBytes(JSObject* obj);

// Adds |flow| to the taint of all bytes of |owner|, as StringTaint::overlay()
// does for a text.
void OverlayTaintOfBytes(JSObject* owner, const TaintFlow& flow);

// For a clone, which has to know whether the taint is that of a message.
SafeStringTaint TaintOfAllBytes(ArrayBufferObject* buffer, bool* ofMessage);
void SetTaintOfAllBytes(JSObject* obj, const StringTaint& taint,
                        bool ofMessage);

}  // namespace js

namespace JS {

template <>
struct GCPolicy<js::BufferTaint> : public IgnoreGCPolicy<js::BufferTaint> {};

}  // namespace JS

#endif  // vm_BufferTaint_h
