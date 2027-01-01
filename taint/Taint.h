/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* vim: set ts=8 sts=4 et sw=4 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/*
 * Modifications Copyright SAP SE. 2019-2021.  All rights reserved.
 */

/* Taint datastructures and function that are used by Spidermonkey and Gecko. */

#ifndef _Taint_h
#define _Taint_h

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <initializer_list>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

// It appears that source_location is not supported as standard and
// breaks windows builds. Keep it behind a debug macro for now.
#ifdef TAINT_DEBUG
#  include <experimental/source_location>
#endif

#include "json.hpp"

using json = nlohmann::json;

/*
 * How to taint:
 *
 * In essence, the browser is made taint aware by extending each string class
 * with some object to store taint information. Next, various pieces of code are
 * modified to propagate this taint information correctly.
 * The final step is to generate taint informatin at a set of predefined
 * sources and monitoring sink accesses for tainted arguments.
 * For a list of sources and sinks the taint/README.md.
 *
 * There are a couple of central data structures (classes) that are used to
 * manage taint information. These are:
 *
 *   TaintLocation      Information about where a taint operation took place
 *
 *   TaintOperation     An operation performed on tainted data. These could be
 *                      operations like substr(), replace(), concat(), ...
 *
 *   TaintFlow          Represent a flow of tainted data through the engine.
 *                      A flow is comprised of a source (e.g. location.hash)
 *                      as well as a set of operations that were performed on
 *                      the original data.
 *
 *   TaintNode          A node in a taint flow. These represent either a taint
 *                      source or an operation.
 *
 *   TaintRange         A range of tainted bytes within a string that all share
 *                      the same taint flow.
 *
 *   StringTaint        Taint information for string objects. Contain a set of
 *                      TaintRange instances.
 *
 * See the comments for each class for more details.
 *
 * Moreover, this file also provide the TaintableString base class which
 * implements some of the basic APIs for dealing with taint aware string.
 *
 * To keep this code portable we try to avoid using any Firefox specific
 * features (except assertions).
 */

using TaintMd5 = std::array<unsigned char, 16>;

/*
 * Information on the location of a taint operation/source/sink
 *
 * Used to track exact operation locations in a taint flow.
 */
class TaintLocation {
 public:
  TaintLocation(std::u16string filename, uint32_t line, uint32_t pos,
                uint32_t next_line, uint32_t next_pos, uint32_t scriptStartLine,
                uint32_t scriptStartColumn, TaintMd5 scriptHash,
                std::u16string function);

  TaintLocation();

  // These work fine as long as we are using stl classes.
  TaintLocation(const TaintLocation& other) = default;
  TaintLocation& operator=(const TaintLocation& other) = default;

  TaintLocation(TaintLocation&& other) noexcept = default;
  TaintLocation& operator=(TaintLocation&& other) noexcept = default;

  const std::u16string& filename() const { return filename_; }
  uint32_t line() const { return line_; }
  uint32_t pos() const { return pos_; }
  uint32_t next_line() const { return next_line_; }
  uint32_t next_pos() const { return next_pos_; }
  uint32_t scriptStartLine() const { return scriptStartLine_; }
  // Where the script begins in that line, as pos() counts, or 0 when nobody
  // knows it. In a page a script stands behind its tag.
  uint32_t scriptStartColumn() const { return scriptStartColumn_; }
  const TaintMd5& scriptHash() const { return scriptHash_; }
  const std::u16string& function() const { return function_; }

 private:
  std::u16string filename_;
  uint32_t line_;
  uint32_t pos_;
  uint32_t next_line_;
  uint32_t next_pos_;
  uint32_t scriptStartLine_;
  uint32_t scriptStartColumn_;
  TaintMd5 scriptHash_;
  std::u16string function_;
};

// Foxhound: the step that JSON.stringify gives the flow of the names of an
// object when it leaves this flow on the brace of the object. The names have no
// taint, and the engine wrote the brace itself, so nothing but JSON.parse is
// told of the sources before this step. The numbers of an object that got a
// cookie have it too, so that no record shows them.
inline constexpr std::string_view kNamesOperation = "JSON.stringify.names";

// Foxhound: one clock of the process for the steps of all flows and for the
// records of all documents (dom/tainting/InputReport.h). What ran later has a
// larger number, also in another thread that was told of it. Never 0.
uint64_t NextTaintNumber();

// Where a text stands in a longer one, from |begin| to before |end|, and how
// long that one is.
struct TaintPart {
  uint32_t begin;
  uint32_t end;
  uint32_t whole;
};

/*
 * An operation performed on tainted data.
 *
 * The nodes of all ranges of a text share one instance, since each operation
 * adds a node to every range.
 */
class TaintOperation {
 public:
  TaintOperation(const char* name, std::initializer_list<std::u16string> args);

  TaintOperation(const char* name, std::vector<std::u16string> args);

  TaintOperation(const char* name, TaintLocation location,
                 std::initializer_list<std::u16string> args);

  TaintOperation(const char* name, TaintLocation location,
                 std::vector<std::u16string> args);

  // Constructs a taint operation with no arguments.
  explicit TaintOperation(const char* name);

  // Constructs a taint operation with location information
  TaintOperation(const char* name, TaintLocation location);

  // These work fine as long as we are using stl classes.
  TaintOperation(const TaintOperation& other) = default;
  TaintOperation& operator=(const TaintOperation& other) = default;

  TaintOperation(TaintOperation&& other) noexcept = default;
  TaintOperation& operator=(TaintOperation&& other) noexcept = default;

  const char* name() const { return name_.c_str(); }
  const std::vector<std::u16string>& arguments() const { return arguments_; }
  const TaintLocation& location() const { return location_; }

  // Getter and setter to mark a taint source
  bool isSource() const { return source_; }
  void setSource() { source_ = true; }

  // When it ran (NextTaintNumber), or 0 when nobody here knows: another process
  // ran it, it came out of a store, or it only stands for a flow that is lost.
  uint32_t number() const { return number_; }
  void forgetNumber() { number_ = numberOfText_ = 0; }
  // For one that says more of |other|, which ran once.
  void takeNumberOf(const TaintOperation& other) {
    number_ = other.number_;
    numberOfText_ = other.numberOfText_;
  }
  // The step of one text when this call gives several, such as a split. It has
  // a number of its own and can have more arguments.
  TaintOperation ofOneText(
      std::initializer_list<std::u16string> arguments = {}) const;

  // Whether an argument can have the text of a cookie, which input reports
  // never tell. Only said of steps whose arguments they tell.
  bool hidesArguments() const { return hidesArguments_; }
  void hideArguments() { hidesArguments_ = true; }

  // The number of the step that the text came out of: this one, or an earlier
  // one when this step left the text as it was.
  uint32_t numberOfText() const { return numberOfText_; }
  void leaveText(uint32_t numberBefore) { numberOfText_ = numberBefore; }

  // Whether this step cut the text out of the one before it. Then part() says
  // where it stood there.
  bool isCut() const { return move_ == Move::Cut; }
  void setCut(uint32_t begin, uint32_t end, uint32_t whole) {
    move_ = Move::Cut;
    part_ = {begin, end, whole};
  }
  // Whether it joined the one before it with others. Then part() says where
  // that one stands in the text.
  bool isJoin() const { return move_ == Move::Join; }
  void setJoin(uint32_t begin, uint32_t end, uint32_t whole) {
    move_ = Move::Join;
    part_ = {begin, end, whole};
  }
  const TaintPart& part() const { return part_; }
  // Of any other step, how long the text is that it gave, and the one that it
  // worked on, or 0 when nobody said.
  uint32_t length() const { return move_ == Move::Other ? lengths_.after : 0; }
  uint32_t lengthBefore() const {
    return move_ == Move::Other ? lengths_.before : 0;
  }
  void setLength(uint32_t length) { setLengths(0, length); }
  void setLengths(uint32_t before, uint32_t after) {
    move_ = Move::Other;
    lengths_ = {before, after};
  }

  // Whether it stands for the names of a text that JSON.parse read. No text has
  // it.
  bool isOfParsedNames() const {
    return arguments_.empty() && name_ == "JSON.parse";
  }

  // Whether the operation only moves text, such as a join or a slice. Every
  // other one changes the characters or tests them.
  bool movesText() const;

  // Whether a text can be the same as before when it went through steps of this
  // kind alone.
  bool canComeBack() const { return kind_ >= 0; }

  // Whether both are the same step: the same operation at the same place in the
  // code, with the same function or the same separator. The other operands are
  // texts, positions and paths, which change from round to round of a loop.
  bool isSameStepAs(const TaintOperation& other) const;

  // Whether the flow before this step is that of the names of an object
  // (kNamesOperation).
  bool isOfNames() const { return isOfNames_; }

  bool isAtSameLocationAs(const TaintOperation& other) const;
  // Whether both have the same name and the same place in the code.
  bool isAtSamePlaceAs(const TaintOperation& other) const;

  static void dump(const TaintOperation& op);

 private:
  static int8_t KindOf(std::string_view name);
  static uint32_t NumberOfStep();

  // The operation name is owned by this instance. It will be copied from the
  // argument string during construction.
  std::string name_;

  // The argument strings are owned by node instances as well.
  std::vector<std::u16string> arguments_;

  // Is this Operation a Source
  bool source_ = false;

  // Its place among the operations that do not change the characters, or -1.
  int8_t kind_ = KindOf(name_);

  bool isOfNames_ : 1 = name_ == kNamesOperation;
  bool hidesArguments_ : 1 = false;

  enum class Move : uint8_t { Other, Cut, Join };
  Move move_ = Move::Other;

  uint32_t number_ = NumberOfStep();
  uint32_t numberOfText_ = number_;
  struct Lengths {
    uint32_t before;
    uint32_t after;
  };
  // Of a step that cut or joined, and of any other one.
  union {
    TaintPart part_;
    Lengths lengths_ = {0, 0};
  };

  TaintLocation location_;
};

using SharedTaintOperation = std::shared_ptr<const TaintOperation>;

/*
 * The nodes of the taint flow graph.
 *
 * Each node stores its parent in the graph as well as the operation
 * and its arguments that led to the creation of this node.
 *
 * Since we want this code to have a minimum of dependencies (so it can be
 * integrated into other engines) we are implementing our own reference counting
 * here.
 */
class TaintNode {
 public:
  // What a node says beside its operation.
  enum Mark : uint8_t {
    // It also stands for all further rounds of its operation
    // (TaintFlow::extend).
    kRepeats = 1,
    // Steps between it and its parent are left out (TaintFlow::extend).
    kAfterGap = 2,
    // How many flows that StringTaint::overlay() put on top of that of a text
    // have their last step here, and how many their first one, in three bits
    // each. What is behind the first one is the flow of the text, and the step
    // on top of the last one is of both.
    kEndsOther = 1 << 2,
    kBeginsOther = 1 << 5,
  };
  static constexpr uint8_t kMostOthers = 7;
  // |marks| with one more end or begin, as far as there is room.
  static constexpr uint8_t WithOther(uint8_t marks, Mark mark) {
    const uint8_t most = kMostOthers * mark;
    return (marks & most) == most ? marks : marks + mark;
  }

  // Constructing a taint node sets the initial reference count to 1. The
  // parent of a root node is null.
  // |round| is for a step that ends the last of some equal rounds of a loop, and
  // tells how many steps each has.
  TaintNode(TaintNode* parent, SharedTaintOperation operation,
            uint8_t marks = 0, uint8_t round = 0);

  // Increments the reference count of this object by one.
  void addref();

  // Decrement the reference count of this object by one. If the reference
  // count drops to zero then this instance will be destroyed.
  void release();

  // Returns the parent node of this node or nullptr if this is a root node.
  TaintNode* parent() { return parent_; }

  // Returns the operation associated with this taint node.
  const TaintOperation& operation() const { return *operation_; }
  const SharedTaintOperation& sharedOperation() const { return operation_; }

  // Cached bitmask of kAttackerSources reached through source nodes along this
  // node's ancestry chain.
  inline uint32_t attackerSourceMask() const;

  // kCompareOnlySourceMask when a compare-only source is on this node's
  // ancestry chain, else 0.
  inline uint32_t compareOnlySourceMask() const;

  // Both masks as cached. A child's mask starts from its parent's.
  inline uint32_t sourceMask() const;

  // Whether a step of kNamesOperation is on this node's ancestry chain.
  inline bool hasNames() const;

  uint8_t marks() const { return marks_; }
  bool repeats() const { return marks_ & kRepeats; }
  // Whether it is in a round of a loop that the flow went back over, so that it
  // can stand for a later one too.
  bool isOfRound() const { return round_ != 0; }
  bool isAfterGap() const { return marks_ & kAfterGap; }
  uint32_t endsOthers() const { return marks_ / kEndsOther & kMostOthers; }
  uint32_t beginsOthers() const { return marks_ / kBeginsOther; }

  // The number of nodes from the root to this one, at most kMostSteps.
  uint16_t steps() const { return steps_; }

  // Tells the origin of the last message that the text came with from others, or
  // is 0 when it came with none. A node has room for one byte, so in one case of
  // 255 two origins have the same.
  uint8_t sender() const { return sender_; }

 private:
  // Prevent clients from deleting us. TaintNodes can only be destroyed
  // through release().
  ~TaintNode();

  // A node takes care of correctly addref()ing and release()ing its parent
  // node.
  TaintNode* parent_;

  std::atomic_uint32_t refcount_;

  uint32_t sourceMask_;

  const uint8_t marks_;
  // The steps in a round of the loop that this one is in, as far as is known, or
  // 0, and how many of them came behind the last round (stepOfRound_).
  const uint8_t round_;
  static constexpr uint16_t kMostSteps = UINT16_MAX - 1;
  const uint16_t steps_;

  // The number of steps at which TaintFlow::extend() looks for a loop again.
  // Flows are shared by threads.
  std::atomic_uint16_t nextCut_;
  const uint8_t stepOfRound_;
  const uint8_t sender_;
  friend class TaintFlow;

  // The operation that led to the creation of this node.
  SharedTaintOperation operation_;

  // TaintNodes aren't supposed to be copied or assigned to (that's why we
  // refcount them), so these operations are unavailable.
  TaintNode(const TaintNode& other) = delete;
  TaintNode& operator=(const TaintNode& other) = delete;
};

static_assert(sizeof(void*) != 8 || sizeof(TaintNode) <= 40,
              "A text can have thousands of ranges with a node for each step");

// Foxhound: sources an attacker fills directly, or through a write gadget in
// storage or cookies. Must remain sorted.
inline constexpr std::string_view kAttackerSources[] = {
    "HashChangeEvent",
    "MessageEvent",
    "NavigationDestination.url",
    "NavigationHistoryEntry.url",
    "StorageEvent",
    "WebSocket.MessageEvent.data",
    "WorkerLocation.hash",
    "WorkerLocation.href",
    "WorkerLocation.pathname",
    "WorkerLocation.search",
    "cookieStore.get",
    "document.baseURI",
    "document.cookie",
    "document.documentURI",
    "document.referrer",
    "localStorage.getItem",
    "location.hash",
    "location.href",
    "location.pathname",
    "location.search",
    "server.reflection",
    "sessionStorage.getItem",
    "window.name",
};

static_assert(std::size(kAttackerSources) <= 30,
              "kAttackerSources must leave bit 31 to compare-only sources and "
              "bit 30 to the names of an object");
static_assert(std::is_sorted(std::begin(kAttackerSources),
                             std::end(kAttackerSources)),
              "kAttackerSources must be sorted");

inline constexpr uint32_t kValidAttackerSourceMask =
    (uint32_t{1} << std::size(kAttackerSources)) - 1u;

constexpr uint32_t AttackerSourceBit(std::string_view name) noexcept {
  const auto* begin = std::begin(kAttackerSources);
  const auto* end = std::end(kAttackerSources);
  const auto* it = std::lower_bound(begin, end, name);
  if (it == end || *it != name) {
    return 0u;
  }
  return uint32_t{1} << static_cast<uint32_t>(it - begin);
}

// Foxhound: sources that only make compare records. They are not attacker
// sources, and sink reports drop the ranges that carry only them. All of them
// set bit 31 of a TaintNode's mask. Must remain sorted.
inline constexpr std::string_view kCompareOnlySources[] = {
    "MessageEvent.origin",
};

static_assert(std::is_sorted(std::begin(kCompareOnlySources),
                             std::end(kCompareOnlySources)),
              "kCompareOnlySources must be sorted");

inline constexpr uint32_t kCompareOnlySourceMask = uint32_t{1} << 31;

static_assert((kValidAttackerSourceMask & kCompareOnlySourceMask) == 0u,
              "compare-only sources must not share a bit with attacker sources");

constexpr uint32_t CompareOnlySourceBit(std::string_view name) noexcept {
  const auto* begin = std::begin(kCompareOnlySources);
  const auto* end = std::end(kCompareOnlySources);
  const auto* it = std::lower_bound(begin, end, name);
  return it != end && *it == name ? kCompareOnlySourceMask : 0u;
}

// Foxhound: the bit of a TaintNode's mask that tells of kNamesOperation. It is
// no source.
inline constexpr uint32_t kNamesMask = uint32_t{1} << 30;

inline uint32_t TaintNode::sourceMask() const {
  return sourceMask_ & ~kNamesMask;
}

inline bool TaintNode::hasNames() const {
  return (sourceMask_ & kNamesMask) != 0u;
}

inline uint32_t TaintNode::attackerSourceMask() const {
  return sourceMask_ & kValidAttackerSourceMask;
}

inline uint32_t TaintNode::compareOnlySourceMask() const {
  return sourceMask_ & kCompareOnlySourceMask;
}

inline constexpr uint32_t kSecretAttackerSourceMask =
    AttackerSourceBit("document.cookie") | AttackerSourceBit("cookieStore.get");
static_assert(kSecretAttackerSourceMask != 0u,
              "cookie attacker sources must be present in kAttackerSources");

// Foxhound: the sources of values that the page stored itself. An attacker fills
// them only through a write gadget.
inline constexpr uint32_t kStoredAttackerSourceMask =
    kSecretAttackerSourceMask | AttackerSourceBit("StorageEvent") |
    AttackerSourceBit("localStorage.getItem") |
    AttackerSourceBit("sessionStorage.getItem");
static_assert(AttackerSourceBit("StorageEvent") != 0u &&
                  AttackerSourceBit("localStorage.getItem") != 0u &&
                  AttackerSourceBit("sessionStorage.getItem") != 0u,
              "storage attacker sources must be in kAttackerSources");

/*
 * Taint flows.
 *
 * An instance of this class represents a flow of tainted data.
 * A flow incorporates all operations that were performed on the object
 * as well as the source of the tainted data.
 *
 * For example, the following piece of JavaScript code:
 *     var a = location.hash;
 *     var b = a.split('|')[0];
 *     var c = b.substring(0, 5);
 *     var d = c.toUpperCase();
 *
 * will result in the following taint flow for |d|:
 *     1. Taint source: location.hash
 *     2. String.prototype.split('|')
 *     3. String.prototype.substring(0, 5)
 *     3. String.prototype.toUpperCase()
 *
 *
 * Internals:
 * ----------
 * In the above example, |a|, |b|, |c| and |d| all have some parts of their
 * taint flows in common. To avoid data duplication, taint flow nodes are shared
 * between different taint flows: there is just one taint node instance for each
 * of the operations in the above example.
 *
 * With this, the taint flows essentially build up a DAG with multiple root
 * nodes, one for each taint source.
 * In this DAG a taint flow represents a path from a root node to any other
 * reachable node (including the root itself).
 *
 * Right now the taint flow DAG is also a set of trees: two different nodes are
 * never merged into a new one, or, said differently, a node always has at most
 * one incoming edge. This might change in the future though and would be
 * required to correctly track the outcome of binary operations on primitive
 * types.
 */
class TaintFlow {
 private:
  // Iterate over the nodes in this flow. A step of kNamesOperation ends it.
  //
  // Note: The iterator does not increment the reference count. Instead, the
  // caller must ensure that the TaintFlow instance is alive during the
  // lifetime of any iterator instance.
  class Iterator {
   public:
    explicit Iterator(TaintNode* head);
    Iterator();

    Iterator(const Iterator& other);

    Iterator& operator++();
    TaintNode& operator*() const;
    bool operator==(const Iterator& other) const;
    bool operator!=(const Iterator& other) const;

   private:
    TaintNode* current_;
  };

 public:
  // Creates an empty taint flow.
  TaintFlow();

  // This constructor takes ownership of the provided taint node, i.e. does
  // *not* increment its refcount.
  // This is usually what the caller wants:
  //    TaintFlow flow(new TaintNode(...));
  explicit TaintFlow(TaintNode* head);

  // Construct a new taint flow from the provided taint source.
  explicit TaintFlow(const TaintOperation& source);

  // Copying taint flows is an O(1) operation since it only requires
  // incrementing the reference count on the head node of the flow.
  TaintFlow(const TaintFlow& other);
  // Moving is even faster..
  TaintFlow(TaintFlow&& other) noexcept;

  explicit TaintFlow(const TaintFlow* other);

  ~TaintFlow();

  // Similar to copying, this is an O(1) operation.
  TaintFlow& operator=(const TaintFlow& other);
  TaintFlow& operator=(TaintFlow&& other) noexcept;

  // Returns the head of this flow, i.e. the newest node in the path.
  TaintNode* head() const { return head_; }

  // Returns the source of this taint flow.
  const TaintOperation& source() const;

  // Constructs a new taint node as child of the current head node and sets
  // the newly constructed node as head of this taint flow.
  //
  // A loop that builds a text, such as `s += c`, would so add a node to every
  // range of the text in every round, and all of them stay alive. So when a loop
  // only moves text, the same step has four nodes. The fourth says that the step
  // repeats, and further rounds add none (taint/docs/TaintFlow.md).
  TaintFlow& extend(SharedTaintOperation operation);
  TaintFlow& extend(TaintOperation operation);

  // As extend(), but always with a node. For flows that are copied.
  TaintFlow& addNode(SharedTaintOperation operation, uint8_t marks = 0,
                     uint8_t round = 0);

  uint32_t steps() const { return head_ ? head_->steps() : 0; }

  // The number of the last step that made or changed the text, or 0 when nobody
  // knows it.
  uint32_t numberOfLastStep() const;

  // Keeps the first step, each source that the flow did not have before, and the
  // newest step, which tells of the gap. For a text that there is no room for
  // otherwise.
  void keepOnlySources();

  // Iterator support
  //
  // Makes it possible to conveniently iterate over all taint nodes of a flow,
  // starting at the newest node.
  // Since TaintNodes are inherently immutable, we can safely return non-const
  // pointers here.
  TaintFlow::Iterator begin() const;
  TaintFlow::Iterator end() const;

  // Foxhound: the sources of the names that a step of kNamesOperation in this
  // flow stands for, and their flow with the steps since then.
  uint32_t sourcesOfNames() const;
  TaintFlow flowOfNames() const;

  // Constructs a new taint node as child of the head node in this flow and
  // returns a new taint flow starting at that node.
  static TaintFlow extend(const TaintFlow& flow, TaintOperation operation);

  // Append two taint flows together. |isOfOther| is for a second one that is no
  // part of how the text was made (TaintNode::kEndsOther).
  static TaintFlow append(const TaintFlow& first, const TaintFlow& second,
                          bool isOfOther = false);

  // Two TaintFlows are equal if they point to the same taint node.
  bool operator==(const TaintFlow& other) const { return head_ == other.head_; }
  bool operator!=(const TaintFlow& other) const { return head_ != other.head_; }

  bool isNotEmpty() const { return !!head_; }

  // Boolean operator, indicates whether this taint flow is empty or not.
  explicit operator bool() const { return isNotEmpty(); }

  static const TaintFlow& getEmptyTaintFlow();

 private:
  struct UntrackedEmptyTag {};
  constexpr explicit TaintFlow(UntrackedEmptyTag) noexcept : head_(nullptr) {}

  // Adds the step of |node|, a node of another flow.
  void addStepOf(const TaintNode& node, uint8_t marks);

  // The nodes with the newest one first.
  std::vector<TaintNode*> nodesOfFlow() const;

  // Gives the flow as it was a round before |operation|, when all steps since
  // then are those of that round. So a loop makes no step that stays. The first
  // way is for a loop that is known, and the second one finds it.
  bool goBackToLastRound(const TaintOperation& operation);
  bool goBackOverRounds(const std::vector<TaintNode*>& nodes,
                        const SharedTaintOperation& operation);

  // The other way of a long flow, whose rounds are not the same.
  void leaveOutWhatComesAgain(const std::vector<TaintNode*>& nodes);

  // The flow without those of |nodes| for which |goes| is true.
  void leaveOut(const std::vector<TaintNode*>& nodes,
                const std::vector<bool>& goes);

  // Last (newest) node of this flow.
  TaintNode* head_;
};

/*
 * Foxhound: tells, from the oldest node of a flow to the newest one, which of
 * them stay when there is no room for the others: the first one, each source
 * that the flow did not have before, and what hides the names of an object.
 */
class NewSources {
 public:
  bool hasToStay(TaintNode& node);

 private:
  // Of the sources so far. The nodes own them.
  std::vector<std::string_view> names_;
};

/*
 * Foxhound: the flows of ranges that take a step at the source of a read or in
 * JSON.parse. They often share a few flows, such as the names in a text of
 * JSON, and share them after the step too. A flow can be made for the moment
 * here, so this keeps each one alive (compare StringTaint::extendPerRange).
 */
class SharedSteps {
 public:
  // |marks| are the same for all.
  const TaintFlow& extend(const TaintFlow& flow,
                          const SharedTaintOperation& operation,
                          uint8_t marks = 0);

 private:
  struct Step {
    TaintFlow before;
    SharedTaintOperation operation;
    TaintFlow after;
    bool wasUsed = false;
  };
  Step known_[4];
  // The next one to go, unless it was used since the last time.
  uint32_t next_ = 0;
};

/*
 * This class represents a range of tainted bytes that share the same taint
 * flow.
 *
 * Ranges are stored with an inclusive begin index and exclusive end index, i.e.
 * [begin, end).
 *
 * Since strings can be concatenated, each string contains a set of taint
 * ranges.
 */
class TaintRange {
 public:
  // Creates an empty range, i.e. begin = end = 0.
  TaintRange();

  // Standard range constructor.
  // |end| must be larger than or equal to |begin|.
  TaintRange(uint32_t begin, uint32_t end, TaintFlow flow);

  TaintRange(const TaintRange& other);
  // Without these a list of ranges that grows would copy each of them.
  TaintRange(TaintRange&& other) noexcept;

  ~TaintRange();

  TaintRange& operator=(const TaintRange& other);
  TaintRange& operator=(TaintRange&& other) noexcept;

  // Comparison Operators for searches
  bool operator<(const TaintRange& other) const;
  bool operator<(uint32_t index) const;
  bool operator>(uint32_t index) const;
  bool operator==(uint32_t index) const;

  bool contains(uint32_t index) const;

  // Returns a reference to the taint flow associated with this range.
  // All bytes in a taint range share the same taint flow.
  TaintFlow& flow() { return flow_; }
  const TaintFlow& flow() const { return flow_; }

  // Returns the start index of this range.
  uint32_t begin() const { return begin_; }

  // Returns the end index of this range.
  // This is the index of the element after the last element inside the range.
  uint32_t end() const { return end_; }

  // Resizes this range.
  void resize(uint32_t begin, uint32_t end);

  // Re-sizes the range to convert from ASCII to base64
  void toBase64();
  // Re-sizes the range to convert from base64 to ASCII
  void fromBase64();

 private:
  static uint32_t convertBaseBegin(uint32_t ntet, uint32_t nwidth,
                                   uint32_t m_tet);
  static uint32_t convertBaseEnd(uint32_t ntet, uint32_t nwidth,
                                 uint32_t m_tet);

  uint32_t begin_, end_;

  TaintFlow flow_;
};

class SafeStringTaint;

/*
 * String taint information.
 *
 * This is the main data structure to describe taint information for string
 * types. It holds a set of taint ranges, each with a different taint flow. A
 * string is tainted if its StringTaint instance contains a least one taint
 * range.
 *
 * For example, the following piece of JavaScript code:
 *    var a = taint('abc');
 *    var b = 'def';
 *    var c = taint('ghi');
 *    var x = a + b + c;
 *
 * will result in |x|'s StringTaint instance to contain two taint ranges: one
 * from [0, 3) and one from [6, 9). Both will have different taint flows
 * associated with them.
 *
 * This class stores no information about the length of the associated string
 * (to avoid data duplication). Thus, most methods require an index.
 *
 * WARNING:
 *
 * This class stores taint ranges as a pointer, but does not delete that
 * pointer during destruction. The reason is that to appear in constexpr
 * statements (as needed by nsString), the destructor must be default.
 *
 * The creator of StringTaint needs to ensure that the clear() method is
 * called before the object is destroyed.
 *
 * For a more convenient version which deletes its own ranges, use
 * SafeStringTaint.
 */
class StringTaint {
 public:
  // Constructs an empty instance without any taint flows.
  explicit constexpr StringTaint() : ranges_(nullptr) {}

  // Constructs a new instance containing a single taint range.
  explicit StringTaint(const TaintRange& range);

  // As above, but also constructs the taint range.
  // TODO make StringTaint(operaton, length) instead.
  StringTaint(uint32_t begin, uint32_t end, const TaintOperation& operation);

  // Construct taint information for a uniformly tainted string.
  explicit StringTaint(const TaintFlow& flow, uint32_t length);

  // Default destructor needed to allow the StringTaint class to
  // act as a literal and appear in constexpr's, e.g. EmptyTaint
  // This means that any instance of StringTaint needs to call
  // clear() before the object goes out of scope to prevent memory leaks
  ~StringTaint() = default;

  // Every string of the browser is copied, assigned, cut and cleared by the
  // functions below. The test for taint is inline in each of them, so that one
  // without any makes no call.
  StringTaint(const StringTaint& other)
      : ranges_(other.ranges_ ? copyOf(*other.ranges_) : nullptr) {}
  StringTaint(StringTaint&& other) noexcept : ranges_(other.ranges_) {
    other.ranges_ = nullptr;
  }
  StringTaint& operator=(const StringTaint& other) {
    // The same pointer is no taint in both, or an assignment to itself.
    if (ranges_ != other.ranges_) {
      clear();
      ranges_ = other.ranges_ ? copyOf(*other.ranges_) : nullptr;
    }
    return *this;
  }
  StringTaint& operator=(StringTaint&& other) noexcept {
    if (this != &other) {
      clear();
      ranges_ = other.ranges_;
      other.ranges_ = nullptr;
    }
    return *this;
  }

  // Create subtaint
  StringTaint(const StringTaint& other, uint32_t begin, uint32_t end)
      : ranges_(nullptr) {
    if (other.ranges_) {
      assignFromSubTaint(other, begin, end);
    }
  }
  StringTaint(const StringTaint& other, uint32_t index)
      : StringTaint(other, index, index + 1) {}

  // Returns true if any characters are tainted.
  bool hasTaint() const { return !!ranges_; }

  // Boolean operator, indicates whether this taint flow is empty or not.
  explicit operator bool() const { return hasTaint(); }

  // Removes all taint information.
  void clear() {
    if (ranges_) {
      deleteRanges();
    }
  }

  // Removes all taint information for the characters in the provided range.
  // TODO rename to clearRange
  void clearBetween(uint32_t begin, uint32_t end) {
    if (ranges_) {
      clearRangesBetween(begin, end);
    }
  }

  // Removes all taint information starting at the given index.
  void clearAfter(uint32_t index) { clearBetween(index, -1); }

  // Removes any taint information for the character at the given index.
  void clearAt(uint32_t index) { clearBetween(index, index + 1); }

  // Shifts all taint information after the given index by the given amount
  // to the right.
  void shift(uint32_t index, int amount) {
    if (ranges_) {
      shiftRanges(index, amount);
    }
  }

  // Inserts new taint information at the given offset.
  //
  // The ranges must not overlap, i.e. the range [index, length of given taint)
  // must be empty before inserting. Use shift() to achieve this if required.
  void insert(uint32_t index, const StringTaint& taint) {
    if (taint.ranges_) {
      insertRanges(index, taint);
    }
  }

  // Replaces taint in the provided range.
  //
  // The provided taint information must not cover a range larger than
  // begin - end.
  void replace(uint32_t begin, uint32_t end, const StringTaint& taint) {
    clearBetween(begin, end);
    insert(begin, taint);
  }

  // Replaces taint in the provided range.
  //
  // This is the equivalent of replacing the range [begin, end) with a string
  // of the given length.
  //
  // The provided taint information must not cover a range larger than the
  // provided length.
  void replace(uint32_t begin, uint32_t end, uint32_t length,
               const StringTaint& taint) {
    clearBetween(begin, end);
    shift(begin, length - (end - begin));
    insert(begin, taint);
  }

  // Returns the taint flow associated with the character at the given index
  // or nullptr if the character is not tainted.
  const TaintFlow* at(uint32_t index) const {
    return ranges_ ? flowAt(index) : nullptr;
  }
  const TaintFlow* operator[](uint32_t index) const { return at(index); }
  const TaintFlow& atRef(uint32_t index) const;

  // That of the flows, the newest one when its parts came out of several steps.
  uint32_t numberOfLastStep() const;

  // Sets the taint flow for the character at the given index.
  // This will override any previous taint information for that character.
  void set(uint32_t index, const TaintFlow& flow);

  // Transforms the string taint instance holding the taint information of
  // a part of the current string, and thus of a substring of the associated
  // string.
  // Taint ranges in the returned instance will be offsetted by -begin to
  // start at zero.
  StringTaint& subtaint(uint32_t begin, uint32_t end);

  // Transforms the taint to hold a part of the current taint, and thus
  // of a substring of the associated string.
  // Taint ranges in the returned instance will be offsetted by -begin to
  // start at zero.
  StringTaint& subtaint(uint32_t index);

  // Adds a taint operation to the taint flows of all ranges in this instance.
  StringTaint& extend(TaintOperation operation);

  // Adds a taint operation to the taint flows of all ranges in this instance,
  // which can be another one for each range. `opForRange` is called with each
  // range and returns the shared operation to add to that range's flow.
  //
  // This exists for operations whose recorded arguments depend on where in the
  // result a range sits, which a single shared operation cannot express: concat
  // uses it to record which operand a range came from. An operation of several
  // ranges has to stay alive between them.
  template <typename OpForRange>
  StringTaint& extendPerRange(OpForRange&& opForRange) {
    if (!ranges_) {
      return *this;
    }
    if (ranges_->size() == 1) {
      ranges_->front().flow().extend(opForRange(ranges_->front()));
      return *this;
    }
    // Ranges with one flow share it after the step too. In a list of objects in
    // a text of JSON the braces, the names and the values take turns, each with
    // flows of their own, so a range is compared with the last four. It holds
    // its flow until its turn. So an equal address is the same flow, and no
    // reference has to be counted, which would take longer than the step in a
    // loop that builds a text.
    struct Step {
      const TaintNode* before = nullptr;
      const TaintOperation* operation = nullptr;
      const TaintRange* taken = nullptr;
      bool wasUsed = false;
    };
    Step known[4];
    // The next one to go, unless it was used since the last time.
    uint32_t next = 0;
    for (TaintRange& range : *ranges_) {
      const TaintNode* before = range.flow().head();
      SharedTaintOperation operation = opForRange(range);
      Step* same = std::find_if(
          std::begin(known), std::end(known), [&](const Step& step) {
            return step.before == before && step.operation == operation.get();
          });
      if (same != std::end(known)) {
        same->wasUsed = true;
        range.flow() = same->taken->flow();
        continue;
      }
      while (known[next].wasUsed) {
        known[next].wasUsed = false;
        next = (next + 1) % std::size(known);
      }
      known[next] = {before, operation.get(), &range};
      next = (next + 1) % std::size(known);
      range.flow().extend(std::move(operation));
    }
    return *this;
  }

  // Adds a taint operation to the taint flows of all ranges in this instance.
  StringTaint& overlay(uint32_t begin, uint32_t end,
                       const TaintOperation& operation);

  // Puts the flow of another text, such as the one that an element was found by,
  // on top of the taint flows of all ranges in this instance.
  StringTaint& overlay(uint32_t begin, uint32_t end, const TaintFlow& flow);

  // Appends a taint range.
  //
  // It is only possible to insert ranges at the end, so the start index of
  // the given range must be equal to or larger than the end index of the
  // last range of this instance.
  StringTaint& append(TaintRange range);

  // Appends all taint ranges from the provided string taint instance.
  //
  // All new ranges will be offsetted by the given factor, which must be
  // larger or equal to the end of the current last range.
  // TODO rename to append
  void concat(const StringTaint& other, uint32_t offset) {
    if (other.ranges_) {
      concatRanges(other, offset);
    }
  }

  // Creates a new taint range for a single character and appends it at offset
  void concat(const TaintFlow& other, uint32_t offset);

  // Whether each range has characters, begins behind the one before and ends
  // within a text of |length| characters.
  bool fits(uint32_t length) const { return !ranges_ || rangesFit(length); }

  // Cuts off whatever does not fit a text of |length| characters.
  void fitTo(uint32_t length) {
    if (!fits(length)) {
      cutTo(length);
    }
  }

  // Whether all |length| characters are of one flow.
  bool isOfOneFlow(uint32_t length) const {
    return ranges_ && ranges_->size() == 1 && ranges_->front().begin() == 0 &&
           ranges_->front().end() == length;
  }

  // Re-sizes all taint ranges to convert from ASCII to base64
  StringTaint& toBase64();
  // Re-sizes all taint ranges to convert from base64 to ASCII
  StringTaint& fromBase64();

  // Iterate over the taint ranges.
  std::vector<TaintRange>::iterator begin();
  std::vector<TaintRange>::iterator end();
  std::vector<TaintRange>::const_iterator begin() const;
  std::vector<TaintRange>::const_iterator end() const;

  inline SafeStringTaint safeCopy() const;
  inline SafeStringTaint safeSubTaint(uint32_t begin, uint32_t end) const;
  inline SafeStringTaint safeSubTaint(uint32_t index) const;

 private:
  StringTaint& overlay(uint32_t begin, uint32_t end, const TaintFlow& flow,
                       bool isOfOther);
  static std::vector<TaintRange>* copyOf(const std::vector<TaintRange>& ranges);

  // The parts of the functions above for a string with taint.
  void deleteRanges();
  void clearRangesBetween(uint32_t begin, uint32_t end);
  void shiftRanges(uint32_t index, int amount);
  void insertRanges(uint32_t index, const StringTaint& taint);
  void concatRanges(const StringTaint& other, uint32_t offset);
  bool rangesFit(uint32_t length) const;
  void cutTo(uint32_t length);
  const TaintFlow* flowAt(uint32_t index) const;

  // Assign a new range vector and delete the old one.
  void assign(std::vector<TaintRange>* ranges);

  // Resize any overlapping ranges
  void removeOverlaps();

  // Set the contents to subtaint of another taint
  void assignFromSubTaint(const StringTaint& other, uint32_t begin,
                          uint32_t end);

  // Here we optimize for the (common) case of untainted strings by only
  // storing a single pointer per instance. This keeps untainted strings
  // small while causing a slight overhead (one additional pointer) for
  // tainted strings.
  // This property is also needed by the JavaScript JIT compilers, see below.
  // The size of this vector can never be zero. If there's no taint stored in
  // this instance then the pointer will be null instead.
  std::vector<TaintRange>* ranges_;
};

// For the JIT we need to guarantee that a StringTaint instance is really only
// a pointer to the taint data, which is null if there is no taint information
// associated with a string.
static_assert(sizeof(StringTaint) == sizeof(void*),
              "Class StringTaint must be compatible with a raw pointer.");

// Empty taint instance for convenience.
// Using a macro here (instead of an exported instance) should be slightly
// faster since no memory accesses are required.
// TODO: in c++17 it should be possible to use something like
// inline constexpr const StringTaint& EmptyTaint = StringTaint();
#define EmptyTaint (StringTaint())

// Foxhound: an empty taint that lives as long as the program. EmptyTaint is a
// temporary, which dangles when it is bound to a reference that outlives the
// expression, as the parser's source units keep their taint.
const StringTaint& EmptyTaintRef();

// Foxhound: OR attackerSourceMask across all taint ranges of |taint|. If
// |outFlow| is non-null, stores the first attacker-sourced flow, preferring
// flows carrying kSecretAttackerSourceMask.
uint32_t CollectAttackerSourceMask(const StringTaint& taint,
                                   TaintFlow* outFlow = nullptr);

// Foxhound: the ranges of a whole script that are a value of an attacker in it. A
// range that is longer than this many units is code and no value, such as the
// script that a page keeps in its storage. With taint on every literal the script
// would be slow, and each constant that it writes into a sink would be reported.
// This is for the literals that lose their taint in Firefox's own way: those of
// functions that are compiled later, of joins that the parser does, and of
// optimized code. A literal of code that is compiled at once has any taint.
constexpr uint32_t kMaxValueLengthInCode = 10000;
SafeStringTaint AttackerTaintOf(const StringTaint& taint);

// Foxhound: kCompareOnlySourceMask when a range of |taint| carries a
// compare-only source, else 0.
uint32_t CollectCompareOnlySourceMask(const StringTaint& taint);

// Foxhound: the attacker bits and the compare-only bit of every range of
// |taint|, in one pass.
uint32_t CollectSourceMask(const StringTaint& taint);

// Tells the senders of the messages that a text came with (TaintNode::sender)
// from those of an equal text, and 0 when there are none.
uint32_t CollectSenders(const StringTaint& taint);

// Foxhound: whether all that |range| tells is the flow of the names of an
// object, on a brace that JSON.stringify wrote.
bool IsRangeOfNames(const TaintRange& range);

// Foxhound: whether sink reports leave |range| out: it carries a compare-only
// source and no attacker source, or is one of names.
bool IsHiddenFromSinks(const TaintRange& range);

// Foxhound: whether sink reports leave out some range of |taint|.
bool HasRangeHiddenFromSinks(const StringTaint& taint);

// Foxhound: whether sink reports keep some range of |taint|.
bool HasSinkTaint(const StringTaint& taint);

/*
 * A version of StringTaint which deletes the taint range pointer when
 * destroyed.
 */
class SafeStringTaint : public StringTaint {
 public:
  // Constructs an empty instance without any taint flows.
  explicit constexpr SafeStringTaint() : StringTaint() {}

  // Constructs a new instance containing a single taint range.
  explicit SafeStringTaint(TaintRange range) : StringTaint(range) {}

  // As above, but also constructs the taint range.
  // TODO make StringTaint(operaton, length) instead.
  SafeStringTaint(uint32_t begin, uint32_t end, const TaintOperation& operation)
      : StringTaint(begin, end, operation) {}

  // Construct taint information for a uniformly tainted string.
  explicit SafeStringTaint(TaintFlow flow, uint32_t length)
      : StringTaint(flow, length) {}

  // Default destructor needed to allow the StringTaint class to
  // act as a literal and appear in constexpr's, e.g. EmptyTaint
  // This means that any instance of StringTaint needs to call
  // clear() before the object goes out of scope.
  ~SafeStringTaint() { clear(); }

  SafeStringTaint(const SafeStringTaint& other) : StringTaint(other) {}
  SafeStringTaint(SafeStringTaint&& other) noexcept
      : StringTaint(std::move(other)) {}
  SafeStringTaint& operator=(const SafeStringTaint& other) {
    StringTaint::operator=(other);
    return *this;
  }
  SafeStringTaint& operator=(SafeStringTaint&& other) noexcept {
    StringTaint::operator=(std::move(other));
    return *this;
  }

  // Create subtaint
  SafeStringTaint(const StringTaint& other, uint32_t begin, uint32_t end)
      : StringTaint(other, begin, end) {}
  SafeStringTaint(const StringTaint& other, uint32_t index)
      : StringTaint(other, index) {}

  explicit SafeStringTaint(const StringTaint& other) : StringTaint(other) {}
  explicit SafeStringTaint(StringTaint&& other) noexcept
      : StringTaint(std::move(other)) {}
  SafeStringTaint& operator=(const StringTaint& other) {
    StringTaint::operator=(other);
    return *this;
  }
  SafeStringTaint& operator=(StringTaint&& other) noexcept {
    StringTaint::operator=(std::move(other));
    return *this;
  }
};

// The taint of a text of |length| characters behind an escaper, which writes one
// or more characters for each of them. |lengthAt| gives how many these are, by
// their place in the new text.
template <typename LengthAt>
SafeStringTaint TaintOfEscapedText(const StringTaint& taint, uint32_t length,
                                   LengthAt&& lengthAt) {
  SafeStringTaint result;
  uint32_t index = 0;
  uint32_t place = 0;
  const auto placeOf = [&](uint32_t character) {
    for (; index < std::min(character, length); index++) {
      place += lengthAt(place);
    }
    return place;
  };
  for (const TaintRange& range : taint) {
    const uint32_t begin = placeOf(range.begin());
    const uint32_t end = placeOf(range.end());
    if (begin < end) {
      result.append(TaintRange(begin, end, range.flow()));
    }
  }
  return result;
}

inline SafeStringTaint StringTaint::safeCopy() const {
  return SafeStringTaint(*this);
}

// Creates the subtaint directly, without a copy of the entire range vector.
inline SafeStringTaint StringTaint::safeSubTaint(uint32_t begin,
                                                 uint32_t end) const {
  return SafeStringTaint(*this, begin, end);
}

inline SafeStringTaint StringTaint::safeSubTaint(uint32_t index) const {
  return SafeStringTaint(*this, index);
}

/*
 * Base class for taint aware string-like objects.
 *
 * This class provides common operations for strings that carry taint
 * information.
 * Since most string classes provide direct access to their underlying character
 * buffer, this class also provides direct (writable) access to the internal
 * taint information.
 *
 * Since we don't want to modify every piece of code that deals with strings
 * anywhere in the browser, we only do the minimum amount of changes to the
 * string classes, i.e. don't modify the signature of every method that changes
 * the string to also accept a StringTaint instance. Taint aware string classes
 * will propagate taint on a "best-effort" basis instead.
 *
 * The general rule of thumbs here is that taint aware string classes will
 * propagate taint if they can (e.g. if given another taint aware string as
 * argument). If that's not possible they will at least remove any taint
 * information where appropriate (e.g. during replacement), which is usually
 * enough. In cases where the string class cannot propagate taint correctly it's
 * the callers responsibility to do so.
 *
 * Methods are provided for different coding styles to "fit into" the different
 * subsystems (mainly Gecko and Spidermonkey).
 */
class TaintableString {
 public:
  TaintableString() : taint_() {}

  ~TaintableString() { taint_.clear(); }

  // TODO: Copy constructor

  // A string is tainted if at least one of its characters is tainted.
  bool isTainted() const { return taint_.hasTaint(); }
  bool IsTainted() const { return taint_.hasTaint(); }

  // Direct access to the associated taint information.
  const StringTaint& taint() const { return taint_; }
  const StringTaint& Taint() const { return taint_; }
  StringTaint& taint() { return taint_; }
  StringTaint& Taint() { return taint_; }

  // Set the taint information directly.
  void setTaint(const StringTaint& new_taint) { taint_ = new_taint; }
  void AssignTaint(const StringTaint& new_taint) { taint_ = new_taint; }
  void setTaint(StringTaint&& new_taint) { taint_ = new_taint; }
  void AssignTaint(StringTaint&& new_taint) { taint_ = new_taint; }

  // Remove all taint information associated with this string.
  void clearTaint() { taint_.clear(); }
  void ClearTaint() { taint_.clear(); }

  // Remove all taint information after an index
  void clearTaintAfter(uint32_t index) { taint_.clearAfter(index); }
  void ClearTaintAfter(uint32_t index) { taint_.clearAfter(index); }

  // Remove taint information at an index
  void clearTaintAt(uint32_t index) { taint_.clearAt(index); }
  void ClearTaintAt(uint32_t index) { taint_.clearAt(index); }

  // Replace taint information from a range
  void ReplaceTaint(uint32_t begin, uint32_t end, uint32_t length,
                    const StringTaint& taint) {
    taint_.replace(begin, end, length, taint);
  }

  // Since we don't have access to the string length of our child class (TODO
  // possible using CRTP somehow?), this API is the best we can offer.
  void appendTaintAt(uint32_t offset, const StringTaint& taint) {
    taint_.concat(taint, offset);
  }
  void AppendTaintAt(uint32_t offset, const StringTaint& taint) {
    taint_.concat(taint, offset);
  }

  void insertTaintAt(uint32_t offset, const StringTaint& taint) {
    taint_.insert(offset, taint);
  }
  void InsertTaintAt(uint32_t offset, const StringTaint& taint) {
    taint_.insert(offset, taint);
  }

  // Initialize the taint information.
  //
  // This can be used instead of the public constructor, as done by JSString
  // and its derived classes.
  void initTaint() { new (&taint_) SafeStringTaint(); }
  void InitTaint() { initTaint(); }

  // Finalize this instance.
  //
  // Same as above, this can be used instead of the destructor. It guarantees
  // that all owned resources of this instance are released.
  void finalize() { taint_.clear(); }

 protected:
  // Protected so child classes can do offset assertions (see
  // js/src/vm/String.h).
  SafeStringTaint taint_;
};

// Make sure the TaintableString class is no larger than its StringTaint member.
static_assert(sizeof(TaintableString) == sizeof(StringTaint),
              "Class TaintableString must be binary compatible with a "
              "StringTaint instance.");

// Set to true to enable various debug outputs regarding end2end tainting
// throughout the engine.
// #define DEBUG_E2E_TAINTING (TAINT_DEBUG)

/*
 * Print a string representation of the given StringTaint instance to stdout.
 */

#ifdef TAINT_DEBUG
void PrintTaint(const StringTaint& taint);

void DumpTaint(const StringTaint& taint,
               std::experimental::source_location location =
                   std::experimental::source_location::current());

void DumpTaintFlow(const TaintFlow& flow);

void DumpTaintOperation(const TaintOperation& operation);

void TaintDebug(std::string_view message,
                std::experimental::source_location location =
                    std::experimental::source_location::current());
#else
void DumpTaint(const StringTaint& taint);

void PrintTaint(const StringTaint& taint);
#endif

/*
 * Parse a StringTaint object from a valid JSON string.
 * Required for incoming taint information in an end-to-end tainting scenario.
 */
SafeStringTaint ParseStringTaintForE2E(const std::string& input);

/*
 * Serialize a StringTaint object into a JSON string:
 * [{begin: 10, end: 20, source: 'src1'}, {begin: 80, end: 90, source: 'src2'}]
 * Required for outgoing taint information in an end-to-end tainting scenario.
 */
std::string SerializeStringTaintForE2E(const StringTaint& taint,
                                       bool addSinks = false);

#endif
