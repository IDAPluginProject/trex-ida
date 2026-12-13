#include "stack_aggregates.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <limits>
#include <map>
#include <set>
#include <unordered_map>
#include <utility>

namespace trex::interproc {

namespace {

// ---------------------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------------------

std::string hex8(uint64_t ea)
{
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%08llx", (unsigned long long)ea);
  return buf;
}

constexpr double kInf = std::numeric_limits<double>::infinity();

/// One observation, in region-relative coordinates.
struct Obs
{
  int64_t off = 0;
  uint32_t size = 0;
  uint32_t evidence = 0;
  /// Excluded from the layout: a bulk copy/fill, or a wide access whose value carries no type
  /// evidence at all. Such an access still extends the region, it just does not create a field.
  bool suppressed = false;
  /// The access is one element of an array (`base + field + stride * i` with a non-constant `i`),
  /// so its byte offset is not known: it belongs to the element template, never to the layout of
  /// the region as a whole.
  bool element_only = false;
  const FrameAccess *src = nullptr;
  /// Structural types of the value that was read/written here.
  std::vector<trex::Index> types;
  bool has_pointer = false;
};

struct StrideInfo
{
  int64_t stride = 0;
  std::set<int64_t> field_offsets;
  std::set<int64_t> const_indices;
  bool dynamic_index = false;
  std::optional<int64_t> bound;
};

struct Region
{
  int64_t begin = 0;
  int64_t end = 0;
  bool initialised = false;
  uint32_t evidence = 0;
  bool extent_speculative = false;
  bool slot_reuse = false;
  /// End offset of the lvar that starts at `begin`, when there is one. Only a hint: Hex-Rays'
  /// own extent over-approximates, so it is used for an array's element count when no loop bound
  /// is available, never for the layout.
  int64_t prior_end = 0;
  std::vector<const FrameAccess *> accesses;
  std::vector<const FrameCall *> calls;
  std::vector<int> lvars;
  std::map<int64_t, StrideInfo> strides;

  void extend(int64_t a, int64_t b)
  {
    if (!initialised)
    {
      begin = a;
      end = b;
      initialised = true;
      return;
    }
    begin = std::min(begin, a);
    end = std::max(end, b);
  }
};

struct Member
{
  int64_t offset = 0;
  uint32_t size = 0;
  bool padding = false;
  uint32_t evidence = 0;
  std::vector<const Obs *> obs;
};

uint32_t evidence_of(const FrameAccess &a)
{
  switch (a.kind)
  {
    case FrameAccessKind::DirectRead:
    case FrameAccessKind::DirectWrite:
      return kEvDirect | (a.from_lvar_offset ? kEvLvarOffset : 0u);
    case FrameAccessKind::AddressTaken:
      return kEvAddressTaken;
    case FrameAccessKind::CallAddress:
      return kEvCallAddress;
    case FrameAccessKind::BulkWrite:
    case FrameAccessKind::BulkRead:
      return kEvBulk;
  }
  return kEvDirect;
}

std::vector<trex::Index> resolve_type_indices(const trex::StructuralTypes &types,
                                              const trex::Variable &v,
                                              size_t func_index)
{
  std::vector<trex::Index> out;
  if (types.ssa == nullptr)
    return out;
  std::optional<std::vector<trex::ssa::Variable>> ssa_vars =
    types.ssa->get_all_matching_variables_for(v, func_index);
  if (!ssa_vars.has_value())
    return out;
  for (const trex::ssa::Variable &sv : *ssa_vars)
  {
    std::optional<trex::Index> idx = types.get_type_index(sv);
    if (idx.has_value())
      out.push_back(*idx);
  }
  return out;
}

bool type_has_pointer(const trex::StructuralTypes &types, const trex::Index &idx)
{
  const trex::StructuralType *t = types.get_type_from_index(idx);
  return t != nullptr && t->pointer_to.has_value();
}

/// A type carries no evidence beyond its size: no operations, no pointee, no fields. Wide accesses
/// to such a value are the SSE/AVX copies a compiler emits for a bulk initialisation, and letting
/// them create fields shatters the region (WYSINWYX §4.8).
bool type_is_size_only(const trex::StructuralTypes &types, const trex::Index &idx)
{
  const trex::StructuralType *t = types.get_type_from_index(idx);
  if (t == nullptr)
    return true;
  return t->pointer_to == std::nullopt && t->colocated_struct_fields.empty()
      && t->integer_ops.empty() && t->boolean_ops.empty() && t->float_ops.empty()
      && !t->observed_boolean && !t->observed_code && !t->observed_array;
}

bool types_differ(const Obs &a, const Obs &b)
{
  if (a.types.empty() || b.types.empty())
    return false; // unknown on at least one side: no evidence of a conflict
  return !(a.types.front() == b.types.front());
}

// ---------------------------------------------------------------------------------------
// layout: exact interval partition
// ---------------------------------------------------------------------------------------

double member_cost(const std::vector<Obs> &obs,
                   int64_t a,
                   int64_t b,
                   const StackAggregateOptions &o)
{
  const int64_t len = b - a;
  if (len <= 0)
    return kInf;

  double cost = o.member_cost;
  int64_t covered = 0;
  std::vector<const Obs *> inside;
  for (const Obs &ob : obs)
  {
    if (ob.suppressed || ob.size == 0)
      continue;
    if (ob.off >= a && ob.off + (int64_t)ob.size <= b)
    {
      inside.push_back(&ob);
      covered += (int64_t)ob.size;
    }
  }

  if (inside.empty())
    return cost + o.padding_byte_cost * (double)len; // pure padding

  cost += o.uncovered_byte_cost * (double)(len - covered);
  for (const Obs *ob : inside)
    if ((int64_t)ob->size != len)
      cost += o.size_mismatch_cost;
  for (size_t x = 0; x < inside.size(); ++x)
    for (size_t y = x + 1; y < inside.size(); ++y)
      if (types_differ(*inside[x], *inside[y]))
        cost += o.type_conflict_cost;
  return cost;
}

/// Cheapest partition of `[0, length)` into members. Cut points are observation boundaries that no
/// (unsuppressed) observation straddles, so every observation lies entirely inside one member; the
/// optimum is a shortest path over the sorted cut points.
std::vector<Member> layout_dp(const std::vector<Obs> &obs,
                              int64_t length,
                              const StackAggregateOptions &o,
                              StackAggregateStats &stats,
                              double *out_cost)
{
  std::vector<Member> members;
  if (out_cost != nullptr)
    *out_cost = 0.0;
  if (length <= 0)
    return members;

  std::vector<int64_t> cuts;
  cuts.push_back(0);
  cuts.push_back(length);
  for (const Obs &ob : obs)
  {
    if (ob.suppressed || ob.size == 0)
      continue;
    const int64_t lo = std::max<int64_t>(0, ob.off);
    const int64_t hi = std::min<int64_t>(length, ob.off + (int64_t)ob.size);
    if (lo > 0 && lo < length)
      cuts.push_back(lo);
    if (hi > 0 && hi < length)
      cuts.push_back(hi);
  }
  std::sort(cuts.begin(), cuts.end());
  cuts.erase(std::unique(cuts.begin(), cuts.end()), cuts.end());

  // Drop every cut that lies strictly inside an observation: a member may contain several
  // observations, but no observation may be split across two members.
  cuts.erase(std::remove_if(cuts.begin(),
                            cuts.end(),
                            [&](int64_t b) {
                              for (const Obs &ob : obs)
                              {
                                if (ob.suppressed || ob.size == 0)
                                  continue;
                                if (ob.off < b && b < ob.off + (int64_t)ob.size)
                                  return true;
                              }
                              return false;
                            }),
             cuts.end());
  if (cuts.size() < 2)
  {
    Member m;
    m.offset = 0;
    m.size = (uint32_t)length;
    m.padding = true;
    members.push_back(m);
    if (out_cost != nullptr)
      *out_cost = o.member_cost + o.padding_byte_cost * (double)length;
    return members;
  }

  const size_t n = cuts.size();
  std::vector<double> best(n, kInf);
  std::vector<size_t> from(n, 0);
  best[0] = 0.0;
  for (size_t j = 1; j < n; ++j)
  {
    for (size_t i = 0; i < j; ++i)
    {
      if (best[i] == kInf)
        continue;
      const double c = best[i] + member_cost(obs, cuts[i], cuts[j], o);
      if (c < best[j])
      {
        best[j] = c;
        from[j] = i;
      }
    }
  }
  stats.dp_states += n * n;
  if (out_cost != nullptr)
    *out_cost = best[n - 1];

  std::vector<std::pair<int64_t, int64_t>> spans;
  for (size_t j = n - 1; j > 0; j = from[j])
    spans.emplace_back(cuts[from[j]], cuts[j]);
  std::reverse(spans.begin(), spans.end());

  for (const auto &sp : spans)
  {
    Member m;
    m.offset = sp.first;
    m.size = (uint32_t)(sp.second - sp.first);
    for (const Obs &ob : obs)
    {
      if (ob.suppressed || ob.size == 0)
        continue;
      if (ob.off >= sp.first && ob.off + (int64_t)ob.size <= sp.second)
      {
        m.obs.push_back(&ob);
        m.evidence |= ob.evidence;
      }
    }
    m.padding = m.obs.empty();
    members.push_back(std::move(m));
  }
  return members;
}

/// The greedy split rule (`SquishySize::constrain` plus the member emission of `to_c_like_type`),
/// kept as a comparison baseline: the interval partition replaces it, and the difference is
/// measurable on the benchmark. The cost is computed with the same `member_cost` the DP uses, so
/// the two are directly comparable.
std::vector<Member> layout_greedy(const std::vector<Obs> &obs,
                                  int64_t length,
                                  const StackAggregateOptions &o,
                                  double *out_cost)
{
  std::map<int64_t, int64_t> sizes;
  for (const Obs &ob : obs)
  {
    if (ob.suppressed || ob.size == 0)
      continue;
    const int64_t loc = ob.off;
    const int64_t len = (int64_t)ob.size;
    if (loc < 0 || loc + len > length)
      continue;

    auto it = sizes.upper_bound(loc);
    if (it == sizes.begin())
    {
      sizes.emplace(loc, len);
    }
    else
    {
      --it;
      const int64_t k = it->first;
      const int64_t v = it->second;
      if (k == loc)
      {
        if (v < len)
        {
          // ignore the longer new size
        }
        else if (v == len)
        {
          // nothing to do
        }
        else
        {
          sizes[k] = len;
          sizes.emplace(k + len, v - len);
        }
      }
      else
      {
        sizes.emplace(loc, len);
        if (k + v > loc)
          sizes[k] = loc - k;
      }
    }

    auto it2 = sizes.upper_bound(loc);
    if (it2 != sizes.end())
    {
      const int64_t k = it2->first;
      if (loc + len > k)
        sizes[loc] = k - loc;
    }
  }

  std::vector<Member> members;
  int64_t start = 0;
  for (const auto &kv : sizes)
  {
    if (kv.first > start)
    {
      Member pad;
      pad.offset = start;
      pad.size = (uint32_t)(kv.first - start);
      pad.padding = true;
      members.push_back(std::move(pad));
    }
    Member m;
    m.offset = kv.first;
    m.size = (uint32_t)kv.second;
    m.padding = false;
    for (const Obs &ob : obs)
    {
      if (ob.suppressed || ob.size == 0)
        continue;
      if (ob.off >= m.offset && ob.off + (int64_t)ob.size <= m.offset + (int64_t)m.size)
      {
        m.obs.push_back(&ob);
        m.evidence |= ob.evidence;
      }
    }
    members.push_back(std::move(m));
    start = kv.first + kv.second;
  }
  // Upstream `to_c_like_type` emits padding only for gaps *between* entries: whatever follows the
  // last observed access is dropped, so the greedy type is shorter than the region it describes.
  if (out_cost != nullptr)
  {
    double c = 0.0;
    for (const Member &m : members)
      c += member_cost(obs, m.offset, m.offset + (int64_t)m.size, o);
    *out_cost = c;
  }
  return members;
}

// ---------------------------------------------------------------------------------------
// regions
// ---------------------------------------------------------------------------------------

struct LocalBounds
{
  int64_t lo = 0;
  int64_t hi = 0;
  bool valid = false;
};

LocalBounds local_bounds(const StackFrame &f)
{
  LocalBounds b;
  int64_t lo = 0;
  int64_t hi = 0;
  for (const FrameLvar &v : f.lvars)
  {
    if (v.is_arg)
      continue;
    lo = std::min(lo, v.stkoff);
    hi = std::max(hi, v.stkoff + (int64_t)v.width);
  }
  if (f.frsize > hi)
    hi = f.frsize;
  if (f.inargoff > 0 && f.inargoff < hi)
    hi = f.inargoff;
  if (hi <= lo)
    return b;
  b.lo = lo;
  b.hi = hi;
  b.valid = true;
  return b;
}

bool access_in_bounds(const FrameAccess &a, const LocalBounds &b)
{
  const int64_t start = a.base_offset + a.field_offset;
  const int64_t len = a.size > 0 ? (int64_t)a.size : 1;
  return start >= b.lo && start + len <= b.hi;
}

bool regions_touch(const Region &a, const Region &b)
{
  return a.begin < b.end && b.begin < a.end;
}

/// Whether any observation or bulk copy spans both regions. This is the only sound reason to treat
/// two seeds as one object.
bool spans_both(const Region &a, const Region &b)
{
  for (const FrameAccess *acc : a.accesses)
  {
    if (acc->size == 0)
      continue;
    const int64_t s = acc->base_offset + acc->field_offset;
    const int64_t e = s + (int64_t)acc->size;
    if (s < b.begin && e > a.end)
      return true;
  }
  for (const FrameAccess *acc : b.accesses)
  {
    if (acc->size == 0)
      continue;
    const int64_t s = acc->base_offset + acc->field_offset;
    const int64_t e = s + (int64_t)acc->size;
    if (s < a.begin && e > b.end)
      return true;
  }
  for (const FrameCall *c : a.calls)
  {
    if (!c->size.has_value())
      continue;
    if (c->dst_offset.has_value())
    {
      const int64_t s = *c->dst_offset;
      const int64_t e = s + (int64_t)*c->size;
      if (s <= a.begin && e >= b.end)
        return true;
    }
    if (c->src_offset.has_value())
    {
      const int64_t s = *c->src_offset;
      const int64_t e = s + (int64_t)*c->size;
      if (s <= a.begin && e >= b.end)
        return true;
    }
  }
  return false;
}

void merge_into(Region &dst, Region &src)
{
  dst.begin = std::min(dst.begin, src.begin);
  dst.end = std::max(dst.end, src.end);
  dst.evidence |= src.evidence;
  dst.extent_speculative = dst.extent_speculative || src.extent_speculative;
  dst.accesses.insert(dst.accesses.end(), src.accesses.begin(), src.accesses.end());
  dst.calls.insert(dst.calls.end(), src.calls.begin(), src.calls.end());
  dst.lvars.insert(dst.lvars.end(), src.lvars.begin(), src.lvars.end());
  for (const auto &kv : src.strides)
  {
    StrideInfo &s = dst.strides[kv.first];
    s.stride = kv.first;
    s.field_offsets.insert(kv.second.field_offsets.begin(), kv.second.field_offsets.end());
    s.const_indices.insert(kv.second.const_indices.begin(), kv.second.const_indices.end());
    s.dynamic_index = s.dynamic_index || kv.second.dynamic_index;
    if (kv.second.bound.has_value())
      s.bound = kv.second.bound;
  }
}

std::vector<Region> build_regions(const StackFrame &frame,
                                  const StackAggregateOptions &options,
                                  StackAggregateStats &stats)
{
  const LocalBounds bounds = local_bounds(frame);
  std::vector<Region> regions;
  if (!bounds.valid)
    return regions;

  std::map<int64_t, size_t> by_base;
  auto region_for = [&](int64_t base) -> Region & {
    auto it = by_base.find(base);
    if (it != by_base.end())
      return regions[it->second];
    by_base.emplace(base, regions.size());
    regions.emplace_back();
    return regions.back();
  };

  for (const FrameAccess &acc : frame.accesses)
  {
    if (!access_in_bounds(acc, bounds))
      continue;
    Region &r = region_for(acc.base_offset);
    r.accesses.push_back(&acc);
    r.evidence |= evidence_of(acc);

    const int64_t start = acc.base_offset + acc.field_offset;
    const int64_t len = acc.size > 0 ? (int64_t)acc.size : 1;
    r.extend(start, start + len);

    if (acc.stride.has_value() && *acc.stride > 0)
    {
      const int64_t s = *acc.stride;
      StrideInfo &si = r.strides[s];
      si.stride = s;
      si.field_offsets.insert(acc.field_offset);
      if (acc.index_const.has_value())
      {
        si.const_indices.insert(*acc.index_const);
        r.extend(start + s * (*acc.index_const),
                 start + s * (*acc.index_const) + len);
      }
      else if (acc.has_index)
      {
        si.dynamic_index = true;
        if (acc.index_bound.has_value() && options.use_loop_bound_as_cap && *acc.index_bound > 1)
        {
          // A constant loop bound is a real cap: the index never reaches it, so the extent it
          // implies is not a guess.
          si.bound = acc.index_bound;
          const int64_t last = s * (*acc.index_bound - 1);
          r.extend(start + last, start + last + len);
        }
        else
        {
          // A dynamic index proves at least one element beyond the field; the true count is
          // unknown, so the extent is a lower bound.
          r.extend(start + s, start + s + len);
          r.extent_speculative = true;
        }
      }
      r.evidence |= kEvStride;
    }
  }

  for (const FrameCall &call : frame.calls)
  {
    if (!call.is_bulk || !call.size.has_value())
      continue;

    // A bulk *fill* (`memset`, MSVC's `0xCC` frame fill) that covers three or more lvars is a frame
    // initialisation, not a copy of one object: it must not create a region, and it must not merge
    // the objects it happens to cover. A bulk *copy* between two frame addresses is different -
    // Hex-Rays routinely splits one object into several lvars, and the copy is exactly the evidence
    // that they are one object.
    int covered_lvars = 0;
    for (const FrameLvar &v : frame.lvars)
    {
      if (v.is_arg || v.width <= 0)
        continue;
      const int64_t v0 = v.stkoff;
      const int64_t v1 = v.stkoff + v.width;
      for (const std::optional<int64_t> &off : { call.dst_offset, call.src_offset })
      {
        if (!off.has_value())
          continue;
        const int64_t c0 = *off;
        const int64_t c1 = c0 + (int64_t)*call.size;
        if (c0 < v1 && v0 < c1)
        {
          ++covered_lvars;
          break;
        }
      }
    }
    const bool is_copy = call.src_offset.has_value();
    if (covered_lvars >= 3 && !is_copy)
      continue;

    for (const std::optional<int64_t> &off : { call.dst_offset, call.src_offset })
    {
      if (!off.has_value())
        continue;
      if (*off < bounds.lo || *off + (int64_t)*call.size > bounds.hi)
        continue;
      Region &r = region_for(*off);
      r.calls.push_back(&call);
      r.evidence |= kEvBulk;
      r.extend(*off, *off + (int64_t)*call.size);
    }
  }

  // Lvars with an aggregate prior that no access touched still deserve a region: the decompiler
  // knows the slot is an object even when the function only takes its address. When accesses
  // already delimited a region, the prior only adds evidence - it must never inflate the extent,
  // because Hex-Rays' own bounds are unreliable (a 32-byte `uint32_t[8]` is typed as a 40-byte
  // `_DWORD[10]`).
  for (const FrameLvar &v : frame.lvars)
  {
    if (v.is_arg || v.width <= 0)
      continue;
    const bool has_prior = v.byref || v.type.find('[') != std::string::npos
                        || v.type.find("struct") != std::string::npos;
    if (!has_prior)
      continue;

    bool started = false;
    for (Region &r : regions)
    {
      if (v.stkoff >= r.begin && v.stkoff < r.end)
      {
        r.evidence |= kEvLvarPrior | (v.byref ? kEvAddressTaken : 0u);
        started = true;
      }
    }
    if (started)
      continue;

    Region &r = region_for(v.stkoff);
    r.evidence |= kEvLvarPrior | (v.byref ? kEvAddressTaken : 0u);
    r.extend(v.stkoff, v.stkoff + v.width);
  }

  // Merge seeds that an observation or a bulk copy spans.
  bool merged = true;
  while (merged)
  {
    merged = false;
    for (size_t i = 0; i < regions.size() && !merged; ++i)
    {
      for (size_t j = i + 1; j < regions.size() && !merged; ++j)
      {
        Region &a = regions[i];
        Region &b = regions[j];
        const bool touching = regions_touch(a, b);
        const bool adjacent = !touching && (a.end == b.begin || b.end == a.begin);
        const bool evidence = spans_both(a, b);
        if (!evidence && !(adjacent && options.merge_adjacent_lvars))
          continue;
        if (touching || evidence || adjacent)
        {
          if (!evidence)
            ++stats.evidence_free_merges;
          else
            a.evidence |= kEvSpanning;
          if (options.debug_regions)
          {
            std::string row = frame.func_name;
            row += "\tmerge [" + std::to_string(b.begin) + "," + std::to_string(b.end)
                 + ") into [" + std::to_string(a.begin) + "," + std::to_string(a.end) + ")";
            row += evidence ? "\tevidence" : "\tno-evidence";
            stats.debug_rows.push_back(std::move(row));
          }
          merge_into(a, b);
          regions.erase(regions.begin() + (long)j);
          ++stats.merged_regions;
          merged = true;
        }
      }
    }
  }

  // Attach lvars, and detect slot reuse: two distinct lvars whose byte ranges overlap. That is the
  // decompiler reusing one slot for two objects with disjoint lifetimes (TIE, TIARA); the region
  // must not be turned into one aggregate without evidence that the two really are one object.
  for (const FrameLvar &v : frame.lvars)
  {
    if (v.is_arg)
      continue;
    for (Region &r : regions)
    {
      if (v.stkoff < r.begin || v.stkoff >= r.end)
        continue;
      r.lvars.push_back(v.idx);
      if (v.stkoff == r.begin && v.width > 0)
        r.prior_end = std::max(r.prior_end, v.stkoff + (int64_t)v.width);
      if (v.width <= 0)
        continue;
      for (const FrameLvar &other : frame.lvars)
      {
        if (other.idx == v.idx || other.is_arg || other.width <= 0)
          continue;
        const int64_t a0 = v.stkoff;
        const int64_t a1 = v.stkoff + v.width;
        const int64_t b0 = other.stkoff;
        const int64_t b1 = other.stkoff + other.width;
        if (a0 < b1 && b0 < a1)
          r.slot_reuse = true;
      }
    }
  }

  // Two regions can still overlap once every evidence-based merge has run: an extrapolated extent
  // (a loop bound, a wide access, a bulk copy) can reach into a neighbouring object. Two objects
  // cannot occupy the same bytes at the same time, so at least one extent is wrong - emitting both
  // would put two types on one stack slot and count the object twice. Keep the better-evidenced
  // region; ties keep the lower base, which makes the choice deterministic.
  std::sort(regions.begin(), regions.end(), [](const Region &a, const Region &b) {
    if (a.begin != b.begin)
      return a.begin < b.begin;
    return a.end < b.end;
  });
  auto strength = [](const Region &r) {
    size_t bits = 0;
    for (uint32_t e = r.evidence; e != 0; e &= e - 1)
      ++bits;
    return bits * 1000 + r.accesses.size();
  };
  std::vector<Region> kept;
  kept.reserve(regions.size());
  for (Region &r : regions)
  {
    bool keep = true;
    for (size_t i = 0; i < kept.size();)
    {
      const Region &k = kept[i];
      if (!(r.begin < k.end && k.begin < r.end))
      {
        ++i;
        continue;
      }
      ++stats.overlapping_regions_dropped;
      if (strength(r) > strength(k))
        kept.erase(kept.begin() + (long)i);
      else
      {
        keep = false;
        break;
      }
    }
    if (keep)
      kept.push_back(std::move(r));
  }

  return kept;
}

std::vector<Obs> build_observations(const Region &region,
                                    const StackFrame &frame,
                                    const trex::StructuralTypes *types,
                                    const StackAggregateOptions &options,
                                    StackAggregateStats &stats)
{
  std::vector<Obs> out;
  for (const FrameAccess *acc : region.accesses)
  {
    if (acc->size == 0)
      continue; // address-taking carries no field observation
    Obs ob;
    int64_t actual = acc->base_offset + acc->field_offset;
    if (acc->stride.has_value() && acc->index_const.has_value())
      actual += (*acc->stride) * (*acc->index_const);
    ob.off = actual - region.begin;
    ob.size = acc->size;
    ob.evidence = evidence_of(*acc);
    ob.src = acc;
    ob.element_only = acc->stride.has_value() && acc->has_index && !acc->index_const.has_value();
    if (types != nullptr && acc->value_var.has_value())
    {
      ob.types = resolve_type_indices(*types, *acc->value_var, frame.func_index);
      for (const trex::Index &idx : ob.types)
        if (type_has_pointer(*types, idx))
          ob.has_pointer = true;
    }

    const bool bulk = acc->kind == FrameAccessKind::BulkWrite
                   || acc->kind == FrameAccessKind::BulkRead;
    // A value that is itself a frame address is a pointer to another object: never suppress it,
    // whatever its size or type.
    const bool is_frame_pointer = acc->value_frame_offset.has_value();
    if (options.suppress_bulk_accesses && !is_frame_pointer)
    {
      if (bulk)
      {
        ob.suppressed = true;
        ++stats.suppressed_accesses;
      }
      else if (acc->size >= options.bulk_suppress_min_size && types != nullptr && !ob.types.empty())
      {
        bool all_size_only = true;
        for (const trex::Index &idx : ob.types)
          if (!type_is_size_only(*types, idx))
            all_size_only = false;
        if (all_size_only && !ob.has_pointer)
        {
          ob.suppressed = true;
          ++stats.suppressed_accesses;
        }
      }
    }
    out.push_back(std::move(ob));
  }

  for (const FrameCall *call : region.calls)
  {
    if (!call->is_bulk || !call->size.has_value())
      continue;
    // A `memcpy(dst, src, n)` touches two regions; the observation belongs to the one this region
    // actually is. Placing it at `dst_offset` regardless would put a `src` region's observation
    // outside the region and stretch its length past the object.
    std::optional<int64_t> offset;
    if (call->dst_offset.has_value() && *call->dst_offset >= region.begin
        && *call->dst_offset < region.end)
      offset = call->dst_offset;
    else if (call->src_offset.has_value() && *call->src_offset >= region.begin
             && *call->src_offset < region.end)
      offset = call->src_offset;
    if (!offset.has_value())
      continue;
    Obs ob;
    ob.off = *offset - region.begin;
    ob.size = (uint32_t)*call->size;
    ob.evidence = kEvBulk;
    ob.suppressed = options.suppress_bulk_accesses;
    if (ob.suppressed)
      ++stats.suppressed_accesses;
    out.push_back(std::move(ob));
  }

  if (options.zero_write_is_padding)
  {
    // A slot that is only ever written with the constant zero and never read back is a padding
    // fill: the compiler zero-initialises the padding of an aggregate it stores wholesale. A read
    // *through a pointer* is invisible here, which is exactly why this is an option - it trades
    // fake fields for lost fields.
    std::set<int64_t> read_offsets;
    for (const Obs &ob : out)
      if (ob.src != nullptr && ob.src->kind == FrameAccessKind::DirectRead)
        read_offsets.insert(ob.off);
    for (Obs &ob : out)
    {
      if (ob.suppressed || ob.src == nullptr)
        continue;
      const FrameAccess &acc = *ob.src;
      if (acc.kind != FrameAccessKind::DirectWrite)
        continue;
      if (!acc.value_is_const || acc.value_const != 0)
        continue;
      if (read_offsets.count(ob.off) != 0)
        continue;
      ob.suppressed = true;
      ++stats.suppressed_accesses;
    }
  }

  return out;
}

// ---------------------------------------------------------------------------------------
// hypothesis selection
// ---------------------------------------------------------------------------------------

/// Turn a callee's recovered pointee layout into observations for a stack region.
///
/// The pointee type follows TRex's convention: the type itself is the field at offset 0, and
/// `colocated_struct_fields` holds the non-zero offsets. Each entry becomes one observation carrying
/// the field's own type index, so the layout and the field types both come from the helper.
void add_callee_observations(const trex::StructuralTypes &types,
                             const trex::Index &pointee,
                             int64_t offset_in_region,
                             std::vector<Obs> &obs,
                             StackAggregateStats &stats)
{
  const trex::StructuralType *t = types.get_type_from_index(pointee);
  if (t == nullptr)
    return;

  bool added = false;
  for (const auto &kv : t->colocated_struct_fields)
  {
    const trex::StructuralType *field_type = types.get_type_from_index(kv.second);
    if (field_type == nullptr)
      continue;
    const std::optional<size_t> size = field_type->observed_size();
    if (!size.has_value() || *size == 0)
      continue;
    Obs ob;
    ob.off = offset_in_region + (int64_t)kv.first;
    ob.size = (uint32_t)*size;
    ob.evidence = kEvCallAddress;
    ob.types.push_back(kv.second);
    ob.has_pointer = field_type->pointer_to.has_value();
    obs.push_back(std::move(ob));
    ++stats.callee_hinted_fields;
    added = true;
  }

  if (t->colocated_struct_fields.find(0) == t->colocated_struct_fields.end())
  {
    const std::optional<size_t> head = t->observed_size();
    if (head.has_value() && *head > 0)
    {
      Obs ob;
      ob.off = offset_in_region;
      ob.size = (uint32_t)*head;
      ob.evidence = kEvCallAddress;
      ob.types.push_back(pointee);
      ob.has_pointer = t->pointer_to.has_value();
      obs.push_back(std::move(ob));
      ++stats.callee_hinted_fields;
      added = true;
    }
  }

  if (added)
    ++stats.callee_hinted_regions;
}

int64_t gcd64(int64_t a, int64_t b)
{
  while (b != 0)
  {
    const int64_t t = a % b;
    a = b;
    b = t;
  }
  return a < 0 ? -a : a;
}

struct ArrayCandidate
{
  bool valid = false;
  int64_t elem_size = 0;
  uint32_t count = 0;
  bool of_struct = false;
  bool approximate = false;
  double cost = kInf;
  std::vector<Member> element;
};

ArrayCandidate try_array(const Region &region,
                         const std::vector<Obs> &obs,
                         const StackAggregateOptions &options,
                         StackAggregateStats &stats)
{
  ArrayCandidate out;
  if (region.strides.empty())
    return out;

  // Element size: the gcd of the observed strides, so that accesses at 16 and 8 both fit.
  int64_t elem = 0;
  for (const auto &kv : region.strides)
    elem = elem == 0 ? kv.first : gcd64(elem, kv.first);
  if (elem <= 0)
    return out;

  bool has_evidence = false;
  for (const auto &kv : region.strides)
    if (kv.second.const_indices.size() >= 2 || kv.second.dynamic_index)
      has_evidence = true;
  if (!has_evidence && options.require_stride_evidence)
    return out;

  // WYSINWYX `SI2ASI`: the element size is the stride, but an access longer than the stride means
  // the accesses overlap and the reference is only approximate.
  int64_t max_access = 0;
  for (const Obs &ob : obs)
    max_access = std::max<int64_t>(max_access, (int64_t)ob.size);
  bool approximate = false;
  if (max_access > elem)
  {
    elem = max_access;
    approximate = true;
  }
  out.approximate = approximate;

  // Map every observation into element coordinates.
  std::vector<Obs> elem_obs;
  for (const Obs &ob : obs)
  {
    if (ob.src == nullptr)
      continue;
    const FrameAccess &acc = *ob.src;
    int64_t off = ob.off;
    if (acc.stride.has_value() && acc.index_const.has_value())
      off -= (*acc.stride) * (*acc.index_const);
    else if (acc.stride.has_value() && acc.has_index)
      off = acc.field_offset - (acc.base_offset - region.begin);
    if (off < 0 || off + (int64_t)ob.size > elem)
      continue; // spans several elements (a whole-array copy): not part of the template
    Obs e = ob;
    e.off = off;
    elem_obs.push_back(std::move(e));
  }
  if (elem_obs.empty())
    return out;

  double elem_cost = 0.0;
  out.element = layout_dp(elem_obs, elem, options, stats, &elem_cost);
  out.cost = elem_cost + options.array_penalty;
  out.elem_size = elem;
  int64_t length = region.end - region.begin;
  if (region.extent_speculative && region.prior_end > region.end)
  {
    // No loop bound and no constant index: the accesses prove an array but not its length. The
    // decompiler's allocation for the lvar is the best available estimate (it over-approximates,
    // so the count is marked approximate).
    length = region.prior_end - region.begin;
    out.approximate = true;
  }
  // Round up: an extent that ends inside an element still proves that element exists.
  out.count = (uint32_t)std::max<int64_t>(1, (length + elem - 1) / elem);
  size_t value_members = 0;
  for (const Member &m : out.element)
    if (!m.padding)
      ++value_members;
  out.of_struct = value_members >= 2;
  out.valid = true;
  return out;
}

/// A struct whose members are one long run of equal-size value fields with no padding between them
/// is very often an array that no stride ever indexed: a `memcpy`-initialised array, or one filled
/// through a pointer the decompiler already resolved to a frame offset. The run is only promoted
/// when the decompiler's own type says "array" or the run is long enough that a struct is unlikely.
ArrayCandidate try_uniform_array(const std::vector<Member> &members,
                                 const Region &region,
                                 const StackAggregateOptions &options)
{
  ArrayCandidate out;
  size_t best_len = 0;
  size_t best_start = 0;
  size_t i = 0;
  while (i < members.size())
  {
    if (members[i].padding)
    {
      ++i;
      continue;
    }
    size_t j = i;
    while (j < members.size() && !members[j].padding && members[j].size == members[i].size)
      ++j;
    if (j - i > best_len)
    {
      best_len = j - i;
      best_start = i;
    }
    i = j;
  }

  const bool prior_is_array = (region.evidence & kEvLvarPrior) != 0;
  if (best_len < 4 || !(prior_is_array || best_len >= 8))
    return out;

  Member element = members[best_start];
  element.offset = 0;
  out.valid = true;
  out.elem_size = (int64_t)element.size;
  out.count = (uint32_t)best_len;
  out.element.push_back(std::move(element));
  out.of_struct = false;
  out.approximate = true;
  out.cost = options.member_cost + options.array_penalty;
  return out;
}

double confidence_of(const Region &region,
                     const std::vector<Member> &members,
                     bool typed_everywhere,
                     bool is_array)
{
  double c = 0.0;
  if (region.evidence & (kEvAddressTaken | kEvCallAddress))
    c += 0.30;
  if (region.evidence & kEvStride)
    c += 0.30;
  if (region.evidence & kEvLvarOffset)
    c += 0.15;
  if (region.evidence & kEvBulk)
    c += 0.10;
  if (typed_everywhere)
    c += 0.15;
  if (region.extent_speculative)
    c -= 0.15;
  if (is_array && !(region.evidence & kEvStride))
    c -= 0.20;
  // A layout that is mostly padding is a weaker claim: those bytes were never observed, so the
  // type is largely an assumption about the tail of the object.
  if (!members.empty())
  {
    uint64_t total = 0;
    uint64_t padding = 0;
    for (const Member &m : members)
    {
      total += m.size;
      if (m.padding)
        padding += m.size;
    }
    if (total > 0)
      c -= 0.15 * (double)padding / (double)total;
  }
  if (c < 0.0)
    c = 0.0;
  if (c > 1.0)
    c = 1.0;
  return c;
}

void fill_fields(StackAggregate &agg,
                 const std::vector<Member> &members,
                 int64_t base,
                 size_t &typed_fields,
                 size_t &value_fields)
{
  for (const Member &m : members)
  {
    StackField f;
    f.offset = base + m.offset;
    f.size = m.size;
    f.is_padding = m.padding;
    f.evidence = m.evidence;
    for (const Obs *ob : m.obs)
    {
      if (ob->src == nullptr)
        continue;
      if (ob->src->value_var.has_value())
        f.value_vars.push_back(*ob->src->value_var);
      if (ob->src->addr_var.has_value())
        f.addr_vars.push_back(*ob->src->addr_var);
      if (ob->src->value_frame_offset.has_value())
        f.pointee_frame_offsets.push_back(*ob->src->value_frame_offset);
      for (const trex::Index &idx : ob->types)
        f.type_indices.push_back(idx);
      if (!ob->types.empty())
        ++typed_fields;
    }
    if (!m.padding)
      ++value_fields;
    agg.fields.push_back(std::move(f));
  }
}

/// A run of three or more same-size wide stores at exactly their own stride is a fill, not a set of
/// fields: `Rec recs[5]{}` is zeroed with 16-byte SSE stores at 0, 16, 32, ... and every one of
/// those stores would otherwise become a 16-byte "field" that forbids any cut inside it.
void mark_tiling_fills(StackFrame &frame)
{
  std::vector<size_t> wide;
  for (size_t i = 0; i < frame.accesses.size(); ++i)
  {
    const FrameAccess &a = frame.accesses[i];
    if (a.kind != FrameAccessKind::DirectWrite || a.size < 16)
      continue;
    wide.push_back(i);
  }
  std::sort(wide.begin(), wide.end(), [&](size_t x, size_t y) {
    const int64_t sx = frame.accesses[x].base_offset + frame.accesses[x].field_offset;
    const int64_t sy = frame.accesses[y].base_offset + frame.accesses[y].field_offset;
    return sx < sy;
  });

  size_t i = 0;
  while (i < wide.size())
  {
    const uint32_t size = frame.accesses[wide[i]].size;
    size_t j = i + 1;
    while (j < wide.size())
    {
      const FrameAccess &prev = frame.accesses[wide[j - 1]];
      const FrameAccess &next = frame.accesses[wide[j]];
      const int64_t prev_start = prev.base_offset + prev.field_offset;
      const int64_t next_start = next.base_offset + next.field_offset;
      if (next.size != size || next_start - prev_start != (int64_t)size)
        break;
      ++j;
    }
    if (j - i >= 3)
      for (size_t k = i; k < j; ++k)
        frame.accesses[wide[k]].kind = FrameAccessKind::BulkWrite;
    i = j;
  }
}

} // namespace

// ---------------------------------------------------------------------------------------
// public API
// ---------------------------------------------------------------------------------------

std::string stack_extvar_key(const std::string &lvar_name, const std::string &func_name,
                             uint64_t func_ea)
{
  return lvar_name + "@" + func_name + "@" + hex8(func_ea);
}

/// The emitted size can exceed the region it came from - an array count extrapolated from a loop
/// bound, or a library prior - and reach into the next object. Two types on one stack slot would
/// double-count the object and make the write-back arbitrary, so the weaker of the two is dropped.
/// Ties keep the lower base, which keeps the choice deterministic.
void resolve_emitted_overlaps(std::vector<StackAggregate> &out,
                              size_t first,
                              StackAggregateStats &stats)
{
  auto strength = [](const StackAggregate &a) {
    size_t bits = 0;
    for (uint32_t e = a.evidence; e != 0; e &= e - 1)
      ++bits;
    return bits * 1000 + a.fields.size();
  };
  std::sort(out.begin() + (long)first, out.end(),
            [](const StackAggregate &a, const StackAggregate &b) {
              if (a.base_offset != b.base_offset)
                return a.base_offset < b.base_offset;
              return a.size < b.size;
            });
  for (size_t i = first; i + 1 < out.size();)
  {
    const StackAggregate &a = out[i];
    const StackAggregate &b = out[i + 1];
    if (a.func_index != b.func_index
        || a.base_offset + static_cast<int64_t>(a.size) <= b.base_offset)
    {
      ++i;
      continue;
    }
    ++stats.overlapping_aggregates_dropped;
    if (strength(b) > strength(a))
    {
      out.erase(out.begin() + (long)i);
      if (i > first)
        --i;
    }
    else
    {
      out.erase(out.begin() + (long)(i + 1));
    }
  }
}

std::vector<StackAggregate> build_stack_aggregates(const std::vector<StackFrame> &frames,
                                                   const trex::StructuralTypes *types,
                                                   const StackAggregateOptions &options,
                                                   StackAggregateStats &stats,
                                                   const std::vector<CalleeHint> *callee_hints,
                                                   const std::vector<StlHint> *stl_hints)
{
  std::vector<StackAggregate> out;
  if (!options.enabled)
    return out;

  for (const StackFrame &original : frames)
  {
    ++stats.frames;
    // The fill reclassification rewrites access kinds, so work on a copy: the caller's frame stays
    // exactly as the frontend reported it.
    StackFrame frame = original;
    mark_tiling_fills(frame);
    std::vector<Region> regions = build_regions(frame, options, stats);
    stats.regions += regions.size();

    if (options.debug_regions)
    {
      for (const FrameCall &call : frame.calls)
      {
        std::string row = frame.func_name;
        row += "\tcall\tcallee=" + call.callee;
        row += "\tbulk=" + std::to_string(call.is_bulk ? 1 : 0);
        row += "\tsize=" + (call.size.has_value() ? std::to_string(*call.size) : std::string("-"));
        row += "\tdst=" + (call.dst_offset.has_value() ? std::to_string(*call.dst_offset)
                                                       : std::string("-"));
        row += "\tsrc=" + (call.src_offset.has_value() ? std::to_string(*call.src_offset)
                                                       : std::string("-"));
        row += "\targs=" + std::to_string(call.frame_args.size());
        stats.debug_rows.push_back(std::move(row));
      }
    }

    const size_t frame_begin = out.size();
    for (const Region &region : regions)
    {
      auto debug = [&](const char *decision) {
        if (!options.debug_regions)
          return;
        std::string row = frame.func_name;
        row += "\tbegin=" + std::to_string(region.begin);
        row += "\tend=" + std::to_string(region.end);
        row += "\tevidence=" + std::to_string(region.evidence);
        row += "\tlvars=";
        for (int idx : region.lvars)
          row += std::to_string(idx) + ",";
        row += "\tslot_reuse=" + std::to_string(region.slot_reuse ? 1 : 0);
        row += "\t";
        row += decision;
        stats.debug_rows.push_back(std::move(row));
      };

      if (!region.initialised || region.end <= region.begin)
      {
        debug("dropped: empty region");
        continue;
      }

      if (region.slot_reuse)
      {
        ++stats.slot_reuse_regions;
        // A reused slot holds two objects with disjoint lifetimes. Without evidence that they are
        // one object, an aggregate here would merge two different things.
        if ((region.evidence & (kEvSpanning | kEvBulk | kEvStride)) == 0)
        {
          debug("dropped: slot reuse without evidence");
          continue;
        }
      }

      std::vector<Obs> obs = build_observations(region, frame, types, options, stats);

      // A standard-library prior outranks inference: the callee's mangled name proves which
      // container the object is, so its layout is a library fact. The corroboration gate is that
      // the region must fit inside the layout and no observed access may fall outside it - which is
      // what stops `v.push_back(local)` from turning the element into a vector.
      if (stl_hints != nullptr)
      {
        const StlHint *prior = nullptr;
        for (const StlHint &hint : *stl_hints)
        {
          if (hint.caller_func != frame.func_index || hint.layout == nullptr)
            continue;
          if (hint.base_offset != region.begin)
            continue;
          prior = &hint;
          break;
        }
        if (prior != nullptr)
        {
          const int64_t prior_size = (int64_t)prior->layout->size;
          int64_t lvar_width = 0;
          for (int idx : region.lvars)
            if (idx >= 0 && idx < (int)frame.lvars.size() && frame.lvars[idx].width > 0)
              lvar_width = std::max<int64_t>(lvar_width, frame.lvars[idx].width);
          const int64_t observed = region.end - region.begin;
          bool consistent = observed <= prior_size && lvar_width <= prior_size;
          if (!consistent)
            ++stats.stl_prior_size_rejected;
          for (const FrameAccess *acc : region.accesses)
          {
            if (acc->size == 0)
              continue;
            const int64_t rel = acc->base_offset + acc->field_offset - region.begin;
            if (rel < 0 || rel + (int64_t)acc->size > prior_size)
              consistent = false;
          }
          if (options.debug_regions)
            stats.debug_rows.push_back(
                frame.func_name + "\tstl_hint\t" + prior->container + "\tcallee=" + prior->callee
                + "\tbase=" + std::to_string(region.begin)
                + "\tobserved=" + std::to_string(observed)
                + "\tlvar=" + std::to_string(lvar_width)
                + "\tprior=" + std::to_string(prior_size)
                + (consistent ? "\tAPPLIED" : "\tREJECTED"));
          if (consistent)
          {
            StackAggregate agg;
            agg.func_index = frame.func_index;
            agg.func_ea = frame.func_ea;
            agg.func_name = frame.func_name;
            agg.base_offset = region.begin;
            agg.size = (uint32_t)prior_size;
            agg.hypothesis = StackHypothesis::Struct;
            agg.evidence = region.evidence | kEvStlPrior;
            agg.from_stl_prior = true;
            agg.stl_container = prior->container;
            agg.lvar_indices = region.lvars;
            agg.confidence = 0.85;
            for (const StlField &f : prior->layout->fields)
            {
              StackField sf;
              sf.offset = (int64_t)f.offset;
              sf.size = f.size;
              sf.evidence = kEvStlPrior;
              sf.is_padding = f.kind == StlFieldKind::Padding;
              sf.prior_pointer = f.kind == StlFieldKind::ElementPointer
                              || f.kind == StlFieldKind::NodePointer;
              for (const FrameAccess *acc : region.accesses)
              {
                if (acc->size == 0 || !acc->value_var.has_value())
                  continue;
                const int64_t rel = acc->base_offset + acc->field_offset - region.begin;
                if (rel >= (int64_t)f.offset
                    && rel + (int64_t)acc->size <= (int64_t)(f.offset + f.size))
                  sf.value_vars.push_back(*acc->value_var);
              }
              agg.fields.push_back(std::move(sf));
            }
            if (region.lvars.size() == 1)
            {
              for (const FrameLvar &v : frame.lvars)
                if (v.idx == region.lvars.front())
                  agg.name = v.name;
            }
            if (agg.name.empty())
              agg.name = "stl_" + prior->container;
            stats.fields += agg.fields.size();
            ++stats.aggregates;
            ++stats.stl_prior_aggregates;
            debug("emitted: standard-library prior");
            out.push_back(std::move(agg));
            continue;
          }
          debug("dropped: prior contradicted by an observed access");
        }
      }

      // A region whose only evidence is that its address was handed to a helper can still get a
      // layout from the helper's recovered pointee type. This is the only way an STL local is
      // recoverable at all: the owning function never touches its fields.
      int64_t length = region.end - region.begin;
      if (callee_hints != nullptr && types != nullptr)
      {
        const size_t before = obs.size();
        for (const CalleeHint &hint : *callee_hints)
        {
          if (hint.caller_func != frame.func_index || !hint.pointee_type.has_value())
            continue;
          if (hint.base_offset < region.begin || hint.base_offset >= region.end)
            continue;
          add_callee_observations(*types, *hint.pointee_type, hint.base_offset - region.begin, obs,
                                  stats);
        }
        // Only the fields a hint contributed may grow the region: the region's own observations are
        // inside it by construction.
        for (size_t i = before; i < obs.size(); ++i)
          length = std::max(length, obs[i].off + (int64_t)obs[i].size);
      }

      if (length <= 0 || (uint64_t)length > options.max_region_size)
      {
        debug("dropped: size out of range");
        continue;
      }

      std::set<int64_t> field_offsets;
      for (const Obs &ob : obs)
        if (!ob.suppressed)
          field_offsets.insert(ob.off);

      const bool has_stride = (region.evidence & kEvStride) != 0;
      // An address-taken scalar is not an aggregate: TRex already types it as a pointer to the
      // scalar. Emitting a one-member struct for it would only add noise, so address-taking and
      // the decompiler's own (unreliable) lvar type never justify an aggregate on their own - they
      // only raise the confidence of one that has fields.
      // Two field offsets or a recovered stride are the only things that justify an aggregate.
      // Bulk evidence extends a region and merges regions, but on its own it says nothing about a
      // layout: a frame fill or a `memcpy` would otherwise turn every touched slot into an object.
      const bool worth = field_offsets.size() >= 2 || has_stride;
      if (!worth)
      {
        debug(("dropped: not worth (field offsets=" + std::to_string(field_offsets.size())
               + ", obs=" + std::to_string(obs.size()) + ")").c_str());
        continue;
      }

      double struct_cost = 0.0;
      std::vector<Obs> struct_obs;
      struct_obs.reserve(obs.size());
      for (const Obs &ob : obs)
        if (!ob.element_only)
          struct_obs.push_back(ob);
      const std::vector<Member> struct_members =
        options.greedy_layout
          ? layout_greedy(struct_obs, length, options, &struct_cost)
          : layout_dp(struct_obs, length, options, stats, &struct_cost);
      // A layout with no field evidence at all is a blob, and a blob is the last resort: it must
      // never win a tie against a hypothesis that explains the same bytes.
      bool struct_is_blob = true;
      for (const Member &m : struct_members)
        if (!m.padding)
          struct_is_blob = false;
      if (struct_is_blob)
        struct_cost += options.blob_penalty;
      ArrayCandidate arr = try_array(region, obs, options, stats);
      // Stride evidence is the stronger signal; only fall back to the uniform-run heuristic when
      // no stride was recovered.
      if (!arr.valid)
        arr = try_uniform_array(struct_members, region, options);

      StackAggregate agg;
      agg.func_index = frame.func_index;
      agg.func_ea = frame.func_ea;
      agg.func_name = frame.func_name;
      agg.base_offset = region.begin;
      agg.size = (uint32_t)length;
      agg.evidence = region.evidence;
      agg.extent_speculative = region.extent_speculative;
      agg.slot_reuse = region.slot_reuse;
      agg.lvar_indices = region.lvars;

      size_t typed_fields = 0;
      size_t value_fields = 0;
      bool use_array = arr.valid && arr.cost < struct_cost;
      if (use_array)
      {
        agg.hypothesis = arr.of_struct ? StackHypothesis::ArrayOfStruct : StackHypothesis::Array;
        agg.elem_size = (uint32_t)arr.elem_size;
        agg.elem_count = arr.count;
        // A count that came from the decompiler's allocation (no loop bound) describes more bytes
        // than the accesses prove; the type has to be as large as the count says, or the emitted
        // `T[N]` would not cover the object.
        if ((int64_t)arr.elem_size * (int64_t)arr.count > length)
          agg.size = (uint32_t)((int64_t)arr.elem_size * (int64_t)arr.count);
        agg.layout_approximate = arr.approximate;
        agg.cost = arr.cost;
        fill_fields(agg, arr.element, 0, typed_fields, value_fields);
        ++stats.arrays;
        if (arr.of_struct)
          ++stats.array_of_structs;
      }
      else
      {
        agg.hypothesis = struct_is_blob ? StackHypothesis::Blob : StackHypothesis::Struct;
        agg.cost = struct_cost;
        fill_fields(agg, struct_members, 0, typed_fields, value_fields);
        if (struct_is_blob)
          ++stats.blobs;
      }

      // An aggregate with no value member says nothing a type can express: installing it would
      // replace the lvar's own type with an opaque blob. Regions whose only evidence is a frame
      // fill or a bulk copy stay out of the result (they are still counted as regions).
      if (value_fields == 0)
      {
        debug("dropped: no value field");
        continue;
      }

      agg.confidence = confidence_of(region,
                                     use_array ? arr.element : struct_members,
                                     value_fields > 0 && typed_fields >= value_fields,
                                     use_array);
      if (agg.confidence < options.min_confidence)
      {
        debug("dropped: below min confidence");
        continue;
      }

      // Name the aggregate after the lvar that covers it, when exactly one does.
      if (region.lvars.size() == 1)
      {
        for (const FrameLvar &v : frame.lvars)
          if (v.idx == region.lvars.front())
            agg.name = v.name;
      }
      if (agg.name.empty())
        agg.name = "stack_" + hex8((uint64_t)region.begin);

      stats.fields += agg.fields.size();
      for (const StackField &f : agg.fields)
        if (f.is_padding)
          ++stats.padding_fields;
      ++stats.aggregates;
      debug(use_array ? "emitted: array" : "emitted: struct");
      out.push_back(std::move(agg));
    }

    resolve_emitted_overlaps(out, frame_begin, stats);
  }
  return out;
}

void apply_stack_aggregates(trex::StructuralTypes &types,
                            std::vector<StackAggregate> &aggregates,
                            const StackAggregateOptions &options,
                            StackAggregateStats &stats)
{
  (void)options;
  if (types.ssa == nullptr)
    return;

  // (function, base offset) -> aggregate index, so a stored frame address resolves to the
  // aggregate it points at.
  std::map<std::pair<size_t, int64_t>, size_t> by_base;
  for (size_t i = 0; i < aggregates.size(); ++i)
    by_base.emplace(std::make_pair(aggregates[i].func_index, aggregates[i].base_offset), i);

  // Pass 1: materialise every aggregate as a structural type.
  for (StackAggregate &agg : aggregates)
  {
    try
    {
      const trex::Index region = types.types.insert_default();

      std::map<int64_t, trex::Index> field_types;
      for (const StackField &field : agg.fields)
      {
        if (field.is_padding)
          continue;
        // Types the observations already resolved (a callee's pointee layout arrives this way),
        // plus whatever the field's own IL variables resolve to in this function.
        std::vector<trex::Index> idxs = field.type_indices;
        for (const trex::Variable &v : field.value_vars)
        {
          std::vector<trex::Index> resolved = resolve_type_indices(types, v, agg.func_index);
          idxs.insert(idxs.end(), resolved.begin(), resolved.end());
        }
        if (idxs.empty() && field.prior_pointer)
        {
          // The standard-library prior says this member is a pointer (`vector::_Myfirst` is a `T *`).
          // Give it a pointee so the recovered type rounds to a pointer instead of an integer.
          const trex::Index pointee = types.types.insert_default();
          const trex::Index pointer = types.types.insert_default();
          types.types.get_mut(pointer).pointer_to = pointee;
          idxs.push_back(pointer);
        }
        if (idxs.empty())
        {
          ++stats.unresolved_fields;
          continue;
        }

        const trex::Index field_idx = types.types.insert_default();
        for (const trex::Index &idx : idxs)
          types.types.join(field_idx, idx);

        if (field.offset == 0)
          types.types.join(region, field_idx);
        else
          field_types.emplace(field.offset, field_idx);
      }

      for (const auto &kv : field_types)
        types.types.get_mut(region).colocated_struct_fields[kv.first] = kv.second;

      std::vector<std::pair<size_t, trex::Padding>> members;
      for (const StackField &field : agg.fields)
        members.emplace_back((size_t)field.size,
                             field.is_padding ? trex::Padding::IsPadding : trex::Padding::IsValue);
      if (members.empty())
        continue;

      types.convert_to_struct(region, members, /*has_unsized_array_at_end=*/false);
      if (agg.hypothesis == StackHypothesis::Array
          || agg.hypothesis == StackHypothesis::ArrayOfStruct)
      {
        types.convert_to_array(region, (size_t)agg.elem_size);
        // Only bake the element count into the type when it is exact. A count taken from the
        // decompiler's own (over-approximating) lvar extent stays an unsized array.
        if (agg.elem_count > 0 && !agg.layout_approximate && !agg.extent_speculative)
          types.types.get_mut(region).array_element_count = (size_t)agg.elem_count;
      }

      // Every variable that held this aggregate's address points at it.
      for (const StackField &field : agg.fields)
        for (const trex::Variable &v : field.addr_vars)
          for (const trex::Index &idx : resolve_type_indices(types, v, agg.func_index))
          {
            types.types.get_mut(idx).pointer_to = region;
            ++stats.pointer_fields;
          }

      agg.type_index = region;
      ++stats.injected_types;
    }
    catch (...)
    {
      // A join can trip a container invariant; keep the rest of the run alive.
      ++stats.injection_failures;
    }
  }

  // Pass 2: a field whose stored value is a frame address becomes a pointer to that aggregate.
  // Runs after every aggregate has an index, because a field may point at a later region.
  for (const StackAggregate &agg : aggregates)
  {
    for (const StackField &field : agg.fields)
    {
      if (field.is_padding || field.pointee_frame_offsets.empty())
        continue;
      for (int64_t offset : field.pointee_frame_offsets)
      {
        const StackAggregate *target = nullptr;
        auto it = by_base.find(std::make_pair(agg.func_index, offset));
        if (it != by_base.end())
          target = &aggregates[it->second];
        else
        {
          for (const StackAggregate &cand : aggregates)
            if (cand.func_index == agg.func_index && offset >= cand.base_offset
                && offset < cand.base_offset + (int64_t)cand.size)
              target = &cand;
        }
        if (target == nullptr || !target->type_index.has_value())
          continue;

        for (const trex::Variable &v : field.value_vars)
          for (const trex::Index &idx : resolve_type_indices(types, v, agg.func_index))
          {
            if (!types.types.get(idx).pointer_to.has_value())
            {
              types.types.get_mut(idx).pointer_to = *target->type_index;
              ++stats.pointer_fields;
            }
          }
      }
    }
  }
}

std::vector<StackBinding> stack_bindings(const std::vector<StackAggregate> &aggregates,
                                         const std::vector<StackFrame> &frames)
{
  std::vector<StackBinding> out;
  std::map<size_t, const StackFrame *> frame_by_index;
  for (const StackFrame &f : frames)
    frame_by_index[f.func_index] = &f;

  for (const StackAggregate &agg : aggregates)
  {
    if (!agg.type_index.has_value() || agg.lvar_indices.size() != 1)
      continue;
    auto fit = frame_by_index.find(agg.func_index);
    if (fit == frame_by_index.end())
      continue;
    const StackFrame &frame = *fit->second;
    for (const FrameLvar &v : frame.lvars)
    {
      if (v.idx != agg.lvar_indices.front() || v.name.empty())
        continue;
      // Only bind when the aggregate really is the lvar: same base, and the lvar's own extent is
      // inside the aggregate. A wider aggregate would need a new lvar (write-back work).
      if (v.stkoff != agg.base_offset)
        continue;
      out.push_back(StackBinding{ stack_extvar_key(v.name, frame.func_name, frame.func_ea),
                                  *agg.type_index });
    }
  }
  return out;
}

} // namespace trex::interproc
