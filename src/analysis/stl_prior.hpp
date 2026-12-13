#pragma once

// Known MSVC C++ standard-library container layouts, used as a *library prior*.
//
// Every layout in this table was read out of a PDB ground-truth dump of MSVC 14.44 x64 code
// (`tests/bench/stl_probe/results/od.groundtruth.json`), not guessed from headers: the offsets and
// sizes below are the flattened member layouts the compiler emitted.
//
// Why a prior is needed at all: for an STL wrapper that lives in a frame, the *owning* function
// usually never touches a field of the wrapper - it takes the address and hands it to an
// out-of-line helper (`_Mypush_back`, `_Grow`, an allocator call). Measured on the STL probe
// corpus: 123 stack locals, zero with intra-procedural field evidence. No amount of intra-procedural
// observation recovers a layout that is never observed.
//
// The evidence that makes the prior sound is the *callee identity*: an MSVC mangled name encodes
// the class template and its arguments, so a call to `?size@?$vector@H@std@@QEBA_KXZ` proves that
// its `this` argument is a `std::vector<int>`. That is Rolf Rolles' observation (MSRE, 2021) applied
// to type recovery instead of to manual RE: once the container is known, its layout is a library
// fact and can be created programmatically.
//
// Soundness gate (applied by the caller, see `stack_aggregates.cpp`):
//   * the callee must be a member of the container,
//   * the frame argument must be argument 0 (`this`),
//   * the observed region must fit inside the layout, and no observed access may fall outside it.
// A `push_back(const T&)` therefore cannot turn a stack element into a vector: the element's region
// is smaller than the container.

#include <cstdint>
#include <string>
#include <vector>

namespace trex::interproc {

/// What a known field is, for typing. The layout itself is (offset, size); this only decides
/// whether the recovered member should be treated as a pointer.
enum class StlFieldKind : uint8_t
{
  /// A pointer to the container's element type (`vector::_Myfirst`).
  ElementPointer = 0,
  /// A pointer to a node type (`list::_Myhead`, `map::_Myhead`).
  NodePointer,
  /// A size/index/capacity (`_Mysize`, `_Myres`, `_Mapsize`, `_Myoff`).
  Size,
  /// An inline buffer or union (`basic_string::_Bx`).
  Buffer,
  /// Anything else: a value whose type depends on the template arguments.
  Value,
  /// Bytes the implementation leaves untyped (`unordered_map`'s alignment hole at 4..8). Emitted
  /// as padding, so the layout tiles its object exactly.
  Padding,
};

struct StlField
{
  uint32_t offset = 0;
  uint32_t size = 0;
  StlFieldKind kind = StlFieldKind::Value;
  const char *name = "";
};

struct StlLayout
{
  /// Canonical container name, as it appears in the mangled name (`vector`, `basic_string`, ...).
  const char *container = "";
  /// Size in bytes on x64.
  uint32_t size = 0;
  std::vector<StlField> fields;
};

/// What a callee name told us.
struct StlRecognition
{
  bool matched = false;
  /// Container name as mangled (`vector`).
  std::string container;
  /// The first template argument as mangled (`H`, `D`, `PEAV...`), empty when it could not be read.
  std::string element;
  /// Size of the element type in bytes when the mangled code is a known primitive, else 0.
  uint32_t element_size = 0;
  /// True when the element type is itself a pointer.
  bool element_is_pointer = false;
  /// The layout of the container, when one is known.
  const StlLayout *layout = nullptr;
};

/// Recognise an MSVC-mangled (or demangled) standard-library member function and return the
/// container it belongs to. Never throws; `matched` is false for anything unrecognised.
StlRecognition recognise_stl_callee(const std::string &callee_name);

/// The known layout of a container, or nullptr. `container` is the mangled template name.
const StlLayout *stl_layout(const std::string &container);

/// Every known layout, for tests and reports.
const std::vector<StlLayout> &stl_layouts();

} // namespace trex::interproc
