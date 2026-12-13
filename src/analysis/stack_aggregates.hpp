#pragma once

// Intra-procedural recovery of aggregates that live in a function's own stack frame.
//
// The TRex core reaches aggregates only through pointer arithmetic (`IntAdd`/`IntSub` chains with a
// pointer-typed side, `src/trex/starts_at_analysis.cpp`). A stack-local struct or array never
// produces such a chain: the decompiler already resolved the access to a frame offset, so the core
// sees an opaque `Copy` into `varnode(stack, off, size)` and records nothing. This pass rebuilds
// those layouts from the frame observations a frontend collected (`stack_frame.hpp`) and injects
// the result into the structural types, so every later phase — rounding, printing, the type plan,
// the write-back — treats a stack aggregate exactly like a pointer-derived one.
//
// The layout problem is solved as an **exact interval partition** rather than with the greedy
// split rule `SquishySize` uses: the admissible cut points are the observation boundaries that no
// observation straddles, and the cheapest partition of the region into members is a shortest path
// over those points (`O(k^2)` for `k` cut points). The cost model charges for invented bytes,
// members that do not match the size of what was observed inside them, and members that would have
// to hold a union of conflicting types. The greedy rule cannot express any of that: it keeps the
// longer of two same-start observations and splits the remainder, and `to_c_like_type` then emits
// *every* remainder as a value member (`src/trex/aggregate_types.cpp`), so the tail of a wide
// access survives as a field with an unconstrained type.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <trex/il.hpp>
#include <trex/joinable_container.hpp>
#include <trex/structural.hpp>

#include "stack_frame.hpp"
#include "stl_prior.hpp"

namespace trex::interproc {

/// Evidence classes, mirroring the research note's E1-E5 plus two structural ones.
enum FrameEvidence : uint32_t
{
  kEvDirect = 1u << 0,       ///< E1: a value was read/written at a field offset (weak).
  kEvAddressTaken = 1u << 1, ///< E2: the frame address was materialised (medium).
  kEvStride = 1u << 2,       ///< E3: an address expression carried a constant stride (medium/strong).
  kEvBulk = 1u << 3,         ///< E4: a constant-size bulk copy/fill covered the region (strong for extent).
  kEvLvarPrior = 1u << 4,    ///< E5: Hex-Rays already typed the lvar as an aggregate (weak).
  kEvLvarOffset = 1u << 5,   ///< an lvar reference carried an internal offset, i.e. several fields in one lvar.
  kEvCallAddress = 1u << 6,  ///< the frame address was passed to a call.
  kEvSpanning = 1u << 7,     ///< one observation spans two seed regions (the only sound merge evidence).
  kEvStlPrior = 1u << 8,     ///< the callee is a standard-library member: the layout is a library fact.
};

/// A standard-library prior for one frame object. The callee's mangled name proves which container
/// the object is; the layout then comes from `stl_prior.hpp` rather than from observation.
struct StlHint
{
  size_t caller_func = 0;
  int64_t base_offset = 0;
  const StlLayout *layout = nullptr;
  std::string container;
  std::string element;
  std::string callee; ///< the mangled name the prior was recognised from
  uint32_t element_size = 0;
  bool element_is_pointer = false;
};

/// One member of a recovered layout.
struct StackField
{
  int64_t offset = 0; ///< relative to the aggregate base (for an array: relative to the element)
  uint32_t size = 0;
  bool is_padding = false;
  uint32_t evidence = 0;
  /// IL variables of the values observed at this field; the analysis joins their structural types.
  std::vector<trex::Variable> value_vars;
  /// Structural types observed at this field, already resolved. Filled from the observations and
  /// from a callee's pointee layout, where no IL variable exists in this function at all.
  std::vector<trex::Index> type_indices;
  /// IL variables that held the address of this field (only for whole-object address-taking).
  std::vector<trex::Variable> addr_vars;
  /// vd frame offsets this field's value was observed to hold (`n1.next = &n2`). Resolved to an
  /// aggregate in `apply_stack_aggregates`, which makes the field a pointer to that aggregate.
  std::vector<int64_t> pointee_frame_offsets;
  /// The standard-library prior says this member is a pointer; `apply_stack_aggregates` gives it a
  /// pointee even when no observation typed it.
  bool prior_pointer = false;
};

enum class StackHypothesis : uint8_t
{
  Struct = 0,
  Array,
  ArrayOfStruct,
  Blob,
};

/// One recovered aggregate.
struct StackAggregate
{
  size_t func_index = 0;
  uint64_t func_ea = 0;
  std::string func_name;
  std::string name;

  int64_t base_offset = 0; ///< vd stack offset
  uint32_t size = 0;

  StackHypothesis hypothesis = StackHypothesis::Struct;
  uint32_t elem_size = 0;  ///< 0 unless an array
  uint32_t elem_count = 0; ///< 0 unless known

  /// Member layout; for an array this is the element template.
  std::vector<StackField> fields;
  /// Indices into the frame's `lvars` covered by this aggregate.
  std::vector<int> lvar_indices;

  uint32_t evidence = 0;
  double cost = 0.0;
  double confidence = 0.0;
  /// True when the extent had to be extrapolated from a loop bound or an assumed element count.
  bool extent_speculative = false;
  /// True when an access is longer than the recovered stride, so the accesses overlap and the
  /// element size is only an approximation (WYSINWYX `SI2ASI` marks such a reference approximate).
  bool layout_approximate = false;
  /// Two different lvars occupy overlapping bytes of this region: the decompiler reused one slot
  /// for two objects with disjoint lifetimes (TIE's stack-slot reuse, TIARA's known precision loss).
  bool slot_reuse = false;
  /// The layout came from the standard-library prior, not from observation.
  bool from_stl_prior = false;
  std::string stl_container;

  /// Filled in by `apply_stack_aggregates`: the type index this aggregate was materialised as.
  std::optional<trex::Index> type_index;
};

struct StackAggregateOptions
{
  bool enabled = true;
  /// Merge two adjacent regions only when an observation or a bulk copy spans both. Off by default:
  /// TIE's result is that direct accesses to adjacent locals are indistinguishable from field
  /// accesses, so an evidence-free merge is a guess.
  bool merge_adjacent_lvars = false;
  /// Require a recovered stride before calling a region an array.
  bool require_stride_evidence = true;
  /// Use the greedy split rule (`SquishySize::constrain`) instead of the exact interval partition.
  /// Only a comparison baseline for the benchmark: it keeps the longer of two same-start
  /// observations and turns every remainder into a value member.
  bool greedy_layout = false;
  /// Use a loop's comparison constant as a cap on the element count.
  bool use_loop_bound_as_cap = true;
  /// Exclude bulk copies/fills and wide untyped accesses from the layout (WYSINWYX §4.8).
  bool suppress_bulk_accesses = true;
  /// Treat a field whose only evidence is a write of the constant zero, and which is never read
  /// back anywhere in the function, as padding. Compilers zero-fill the padding of an aggregate
  /// they initialise wholesale (`mov #0, a@4` between an `int` and a pointer), and such a write
  /// is indistinguishable from a real field by access pattern alone - which is why this is an
  /// option and not a rule. Off by default: it trades fake fields for lost fields.
  bool zero_write_is_padding = false;
  /// Minimum size for the "wide untyped access" suppression to apply. 16 is the SSE width a
  /// compiler uses for a frame fill or a struct copy; an 8-byte access is an ordinary field access
  /// (a pointer member, a `uint64_t`), and suppressing it loses real fields.
  uint32_t bulk_suppress_min_size = 16;
  /// Drop aggregates below this confidence.
  double min_confidence = 0.0;
  /// Regions larger than this are ignored (guards against a bogus frame geometry).
  uint32_t max_region_size = 8192;
  /// Record one debug line per region in `StackAggregateStats::debug_rows`.
  bool debug_regions = false;

  // ---- cost model (see `member_cost` in the .cpp) ----
  // The ordering that matters: a member that asserts a *typed* field over bytes nothing was ever
  // observed to touch must be more expensive than emitting honest padding, and merging two
  // observations into one member must be more expensive than keeping them apart. Otherwise the
  // optimum is "one big member", which is exactly the failure the greedy split rule has.
  double member_cost = 0.5;          ///< per emitted member
  double padding_byte_cost = 0.25;   ///< per byte of a member no observation covers
  double uncovered_byte_cost = 1.0;  ///< per byte inside a value member not covered by an observation
  double size_mismatch_cost = 1.0;   ///< per observation whose size differs from its member's
  double type_conflict_cost = 2.0;   ///< per pair of observations in one member with different types
  double array_penalty = 1.5;        ///< charged once for the array hypothesis
  double blob_penalty = 4.0;         ///< charged once for "one opaque member"
};

struct StackAggregateStats
{
  size_t frames = 0;
  size_t regions = 0;
  size_t aggregates = 0;
  size_t fields = 0;
  size_t padding_fields = 0;
  size_t arrays = 0;
  size_t array_of_structs = 0;
  size_t blobs = 0;
  size_t merged_regions = 0;
  size_t evidence_free_merges = 0;
  size_t overlapping_regions_dropped = 0; ///< regions dropped because a stronger one overlaps them
  size_t overlapping_aggregates_dropped = 0; ///< emitted aggregates dropped for the same reason
  size_t suppressed_accesses = 0;
  size_t unresolved_fields = 0;
  size_t dp_states = 0;
  size_t slot_reuse_regions = 0;
  size_t stl_prior_aggregates = 0;
  size_t stl_hint_calls = 0;         ///< frame calls whose callee has a name
  size_t stl_hint_frame_args = 0;    ///< ... and at least one frame address argument
  size_t stl_hint_recognised = 0;    ///< ... whose callee name is a known container member
  size_t stl_hint_arg0 = 0;          ///< ... with the frame address at argument 0 (`this`)
  size_t stl_hints = 0;              ///< hints handed to the pass
  size_t stl_prior_size_rejected = 0; ///< hints dropped: the object is not that large
  size_t callee_hinted_regions = 0;
  size_t callee_hinted_fields = 0;
  size_t callee_hint_sites = 0;        ///< call sites examined for a hint
  size_t callee_hint_pointee_args = 0; ///< `&local` arguments on the stack
  size_t callee_hint_params = 0;       ///< callee parameters whose type resolved
  size_t callee_hint_pointees = 0;     ///< ... and whose type is a pointer
  size_t callee_hint_callees = 0;      ///< frame calls whose callee resolved to a function
  size_t callee_hint_ifaces = 0;       ///< ... that has a recorded call interface
  size_t injected_types = 0;
  size_t injection_failures = 0;
  size_t pointer_fields = 0;
  /// One line per region considered, with the reason it was kept or dropped. Only filled when the
  /// caller asks for it (`StackAggregateOptions::debug_regions`); it is what makes a missed
  /// aggregate diagnosable instead of invisible.
  std::vector<std::string> debug_rows;
};

/// A callee's recovered pointee layout, offered to a stack region.
///
/// An STL local (`std::vector`, `std::map`, ...) is only ever address-taken and handed to an
/// out-of-line helper in the function that owns it: the field accesses happen inside the helper, so
/// the owning function has no field evidence at all (measured: every STL case in the corpus has
/// `call_address` records and nothing else). The helper's parameter pointee, on the other hand, may
/// carry a layout that the inter-procedural pass recovered. This is TIE's pointer hint, generalised
/// from "the address was taken" to "the address was taken and passed to a function whose parameter
/// layout we know".
struct CalleeHint
{
  size_t caller_func = 0;
  /// vd stack offset of the addressed local.
  int64_t base_offset = 0;
  /// The callee parameter's pointee type, resolved by the caller of this pass.
  std::optional<trex::Index> pointee_type;
};

/// Build the aggregates for every frame. `types` is optional: when given, it is used to price type
/// conflicts in the layout, to record which fields carry pointer evidence, and to read the layouts
/// behind `callee_hints`.
std::vector<StackAggregate> build_stack_aggregates(const std::vector<StackFrame> &frames,
                                                   const trex::StructuralTypes *types,
                                                   const StackAggregateOptions &options,
                                                   StackAggregateStats &stats,
                                                   const std::vector<CalleeHint> *callee_hints = nullptr,
                                                   const std::vector<StlHint> *stl_hints = nullptr);

/// Materialise every aggregate as a structural type: one fresh type index per aggregate, the
/// joined field types attached as `colocated_struct_fields`, and every variable that held the
/// aggregate's address retyped to point at it. Mutates `types` in place.
void apply_stack_aggregates(trex::StructuralTypes &types,
                            std::vector<StackAggregate> &aggregates,
                            const StackAggregateOptions &options,
                            StackAggregateStats &stats);

/// An external-variable binding that makes an aggregate reachable from serialization.
struct StackBinding
{
  std::string extvar;
  trex::Index index;
};

/// Bindings for the aggregates that are covered by exactly one lvar: the lvar's external-variable
/// key is bound to the aggregate's type, so the existing plan/write-back path installs it without
/// any new apply code. Multi-lvar aggregates are deliberately left unbound (they need a new lvar).
std::vector<StackBinding> stack_bindings(const std::vector<StackAggregate> &aggregates,
                                         const std::vector<StackFrame> &frames);

/// External-variable key of a frame lvar, in the `<lvar>@<func>@<ea-hex>` form the IDA frontend
/// uses (`trex::ida::variable_key`). Kept here so the analysis and the frontend agree on it.
std::string stack_extvar_key(const std::string &lvar_name, const std::string &func_name,
                             uint64_t func_ea);

} // namespace trex::interproc
