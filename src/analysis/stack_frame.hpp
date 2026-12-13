#pragma once

// Frame observations collected by a frontend, consumed by `stack_aggregates.cpp`.
//
// Deliberately IDA-free: the IDA lifter fills these in (`src/frontends/ida/ida_lift.cpp`), and the
// analysis in `src/analysis/stack_aggregates.cpp` consumes them without the SDK. Everything here is
// plain data; no inference happens in this header.
//
// Offsets are **vd stack offsets** (`lvar_t::get_stkoff()`), i.e. the same coordinate the lifter
// uses for `Variable::varnode(SPACE_STACK, ...)`. Nothing here converts to IDA offsets; the
// write-back uses the recorded `lvar_locator_t` instead.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <trex/il.hpp>

namespace trex::interproc {

/// What a frame access does to the bytes it touches.
enum class FrameAccessKind : uint8_t
{
  /// A value was read out of the frame slot (`mop_l`/`mop_S` in a value position, or a load
  /// through an address that resolves to a frame offset).
  DirectRead = 0,
  /// A value was written into the frame slot.
  DirectWrite,
  /// The frame address itself was materialised (`mop_a`, `&local`). No bytes are read or written;
  /// this is the strongest evidence that the slot is an *object* rather than a scalar.
  AddressTaken,
  /// The frame address was passed to a call.
  CallAddress,
  /// Constant-size bulk fill/copy into the slot (`memset`/`memcpy`/`memmove` destination).
  BulkWrite,
  /// Constant-size bulk read out of the slot (source of a bulk copy).
  BulkRead,
};

/// One observed access to the stack frame.
struct FrameAccess
{
  /// vd stack offset of the object base (the lvar's `stkoff`, or the raw `mop_S` offset).
  int64_t base_offset = 0;
  /// Constant displacement inside the object (`lvar_ref_t::off`, or the constant addend of an
  /// address expression). Zero for a whole-object access.
  int64_t field_offset = 0;
  /// Bytes touched. Zero for `AddressTaken`/`CallAddress`.
  uint32_t size = 0;

  FrameAccessKind kind = FrameAccessKind::DirectRead;

  /// Constant multiplier of the index term of the address expression (`#0x10 * i`), when one was
  /// recovered. Its presence is what distinguishes an array access from a field access.
  std::optional<int64_t> stride;
  /// The index term exists but its value is not a constant.
  bool has_index = false;
  /// Constant value of the index term, when it is one.
  std::optional<int64_t> index_const;
  /// Constant the index variable was compared against in a conditional branch (`jge i, #4`),
  /// recovered by the frontend. Only a cap: it never proves the loop runs to completion.
  std::optional<int64_t> index_bound;

  /// IL address of the instruction carrying the access, and which operand it came from
  /// (0 = destination, 1 = `l`, 2 = `r`).
  uint64_t il_pc = 0;
  uint8_t operand = 0;

  /// Index into `mba_t::vars`, or -1 for a raw `mop_S` slot.
  int lvar_idx = -1;
  /// The lvar reference carried an internal offset (`lvar_ref_t::off != 0`).
  bool from_lvar_offset = false;

  /// IL variable of the value that was read/written. This is what types the field: the analysis
  /// resolves it to SSA variables and joins their structural types.
  std::optional<trex::Variable> value_var;
  /// IL variable holding the frame address (`&local` temporary), when one was materialised.
  std::optional<trex::Variable> addr_var;
  /// Set when the value read/written is itself a frame address (`n1.next = &n2`): the vd offset of
  /// the object it points at. This is what links two stack regions through a pointer field.
  std::optional<int64_t> value_frame_offset;
  /// The written value is a literal constant. A zero write into a slot that is never read back is
  /// a padding fill, not a field - see `StackAggregateOptions::zero_write_is_padding`.
  bool value_is_const = false;
  uint64_t value_const = 0;
};

/// One Hex-Rays local variable that lives on the stack.
struct FrameLvar
{
  int idx = -1;
  std::string name;
  int64_t stkoff = 0;
  int width = 0;
  /// The decompiler decided the variable is accessed by reference (its address is taken).
  bool byref = false;
  bool is_arg = false;
  bool used = false;
  /// The decompiler's own type for the variable, printed. A prior only: its extent is unreliable
  /// (measured: a 32-byte `uint32_t[8]` becomes a 40-byte `_DWORD[10]`).
  std::string type;
};

/// A call whose argument is a frame address.
struct FrameCall
{
  std::string callee;
  /// Machine address of the callee, or `~0` when it could not be resolved.
  uint64_t callee_ea = ~uint64_t{ 0 };
  uint64_t il_pc = 0;
  std::optional<int64_t> dst_offset;
  std::optional<int64_t> src_offset;
  std::optional<uint64_t> size;
  /// True for a recognised constant-size bulk copy/fill (`memcpy`/`memmove`/`memset`).
  bool is_bulk = false;
  /// Every argument that is a frame address, as `(argument index, vd stack offset)`. This is what
  /// lets a stack object take its layout from the callee's recovered parameter pointee: an STL
  /// local is only ever handed to helpers, never touched in the function that owns it.
  std::vector<std::pair<size_t, int64_t>> frame_args;
};

/// Everything the frontend observed about one function's stack frame.
struct StackFrame
{
  uint64_t func_ea = 0;
  size_t func_index = 0;
  std::string func_name;

  // Frame geometry, straight off `mba_t`.
  int64_t frsize = 0;    ///< size of the local-variable area
  int64_t frregs = 0;    ///< size of the saved-register area
  int64_t retsize = 0;   ///< size of the return address
  int64_t inargoff = 0;  ///< offset of the first incoming stack argument
  int64_t minstkref = 0; ///< lowest stack location whose address was taken
  int64_t stacksize = 0; ///< maximal frame size
  int shadow_args = 0;   ///< size of the Windows x64 shadow-argument area

  std::vector<FrameLvar> lvars;
  std::vector<FrameAccess> accesses;
  std::vector<FrameCall> calls;
};

} // namespace trex::interproc
