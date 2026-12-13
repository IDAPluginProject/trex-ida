#include "ida_frame.hpp"

#include <funcs.hpp>

#include <algorithm>
#include <cctype>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "ida_lift.hpp"

namespace trex::ida {

namespace {

using trex::interproc::FrameAccess;
using trex::interproc::FrameAccessKind;
using trex::interproc::FrameCall;
using trex::interproc::FrameLvar;
using trex::interproc::StackFrame;

/// How an operand is used by its instruction. The distinction that matters is address-vs-value: a
/// stack slot reached through an address expression is a frame access, while a stack slot used as
/// a value is a read or a write of the slot itself.
enum class Role
{
  Dest,
  Src,
  Addr,
  Skip,
};

/// One node of an address expression, after partial evaluation.
struct Term
{
  enum class Kind
  {
    None,
    Frame, ///< `&local` (optionally plus a constant)
    Const,
    Index, ///< a value multiplied by a stride
  };

  Kind kind = Kind::None;

  // Frame
  int64_t frame_base = 0;
  int64_t frame_field = 0;
  int lvar_idx = -1;
  bool from_lvar_offset = false;

  // Const
  int64_t const_value = 0;

  // Index
  bool has_index = false;
  int64_t stride = 1;
  bool index_is_const = false;
  int64_t index_const = 0;
  bool index_has_bound = false;
  int64_t index_bound = 0;
};

bool is_jcc_opcode(mcode_t op)
{
  return is_mcode_jcond(op);
}

bool is_compare_opcode(mcode_t op)
{
  switch (op)
  {
    case m_jcnd:
    case m_jnz:
    case m_jz:
    case m_jae:
    case m_jb:
    case m_ja:
    case m_jbe:
    case m_jg:
    case m_jge:
    case m_jl:
    case m_jle:
      return true;
    default:
      return false;
  }
}

std::string lower(std::string s)
{
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return (char)std::tolower(c); });
  return s;
}

/// The IL variable the lifter would produce for this operand, without emitting anything.
///
/// Mirrors `Lifter::dest_varnode` for the cases that matter here. Register operands whose mreg has
/// no processor register are left unresolved (the lifter allocates a pseudo varnode for those, and
/// its id is not reproducible outside the lifter).
std::optional<trex::Variable> il_var_of(const mop_t &op, int size)
{
  const int sz = size > 0 ? size : op.size;
  if (sz <= 0)
    return std::nullopt;
  switch (op.t)
  {
    case mop_r:
    {
      const int preg = mreg2reg(op.r, sz);
      if (preg < 0)
        return std::nullopt;
      return trex::Variable::varnode(SPACE_REGISTER, (size_t)preg, (size_t)sz);
    }
    case mop_l:
    {
      if (op.l == nullptr)
        return std::nullopt;
      const lvar_t &v = op.l->var();
      if (v.is_stk_var())
        return trex::Variable::varnode(SPACE_STACK, (size_t)(v.get_stkoff() + op.l->off), (size_t)sz);
      if (v.is_reg_var())
      {
        const int preg = mreg2reg(v.get_reg1(), sz);
        if (preg >= 0)
          return trex::Variable::varnode(SPACE_REGISTER, (size_t)preg, (size_t)sz);
      }
      return std::nullopt;
    }
    case mop_S:
      if (op.s == nullptr)
        return std::nullopt;
      return trex::Variable::varnode(SPACE_STACK, (size_t)op.s->off, (size_t)sz);
    default:
      return std::nullopt;
  }
}

class Observer
{
public:
  Observer(mba_t *mba, StackFrame &out) : mba_(mba), out_(out) {}

  void prepare()
  {
    collect_geometry();
    collect_lvars();
    collect_bounds();
  }

  void run()
  {
    prepare();
    for (int bi = 0; bi < mba_->qty; ++bi)
    {
      const mblock_t *blk = mba_->get_mblock(bi);
      if (blk == nullptr)
        continue;
      for (const minsn_t *mi = blk->head; mi != nullptr; mi = mi->next)
        observe_insn(*mi);
    }
  }

  /// Fill in the IL variable of the value each access recorded by the last `observe_insn` read or
  /// wrote. A value that reaches memory through a nested instruction has a fresh temporary as its
  /// IL variable, and only the emitted IL knows its id.
  void attach(const std::vector<trex::Instruction> &emitted)
  {
    if (last_begin_ >= out_.accesses.size())
      return;
    const trex::Variable *store_value = nullptr;
    const trex::Variable *load_value = nullptr;
    // The outer operation is emitted *after* whatever its operands needed: an address expression
    // that contains a nested instruction lifts that instruction first. So the value of this
    // microinstruction's access is the last store/load of the emitted block, not the first one -
    // taking the first would type the field with the nested load's result.
    for (const trex::Instruction &ins : emitted)
    {
      if (ins.op.kind == trex::OpKind::Store)
        store_value = &ins.inputs[1];
      else if (ins.op.kind == trex::OpKind::Load)
        load_value = &ins.output;
    }
    for (size_t i = last_begin_; i < out_.accesses.size(); ++i)
    {
      FrameAccess &a = out_.accesses[i];
      if (a.value_var.has_value())
        continue;
      if (a.kind == FrameAccessKind::DirectWrite && store_value != nullptr && store_value->is_used())
        a.value_var = *store_value;
      else if (a.kind == FrameAccessKind::DirectRead && load_value != nullptr
               && load_value->is_used())
        a.value_var = *load_value;
    }
  }

  /// Record the frame accesses of one microinstruction.
  void observe(const minsn_t &ins) { observe_insn(ins); }

private:
  // ------------------------------------------------------------------ frame
  // geometry + lvars

  void collect_geometry()
  {
    out_.func_ea = (uint64_t)mba_->entry_ea;
    out_.frsize = (int64_t)mba_->frsize;
    out_.frregs = (int64_t)mba_->frregs;
    out_.retsize = (int64_t)mba_->retsize;
    out_.inargoff = (int64_t)mba_->inargoff;
    out_.minstkref = (int64_t)mba_->minstkref;
    out_.stacksize = (int64_t)mba_->stacksize;
    out_.shadow_args = mba_->shadow_args;
  }

  void collect_lvars()
  {
    for (int i = 0; i < mba_->vars.size(); ++i)
    {
      const lvar_t &v = mba_->vars[i];
      if (!v.is_stk_var())
        continue;
      FrameLvar f;
      f.idx = i;
      f.name = v.name.c_str();
      f.stkoff = (int64_t)v.get_stkoff();
      f.width = v.width;
      f.is_arg = v.is_arg_var();
      f.used = v.used();
      f.type = dstr(&v.tif);
      // The decompiler marks a variable it accesses by reference; `tif` then points at the object.
      f.byref = v.tif.is_array() || v.tif.is_struct() || v.tif.is_union();
      out_.lvars.push_back(std::move(f));
    }
  }

  // ------------------------------------------------------------------ loop
  // bounds

  void collect_bounds()
  {
    for (int bi = 0; bi < mba_->qty; ++bi)
    {
      const mblock_t *blk = mba_->get_mblock(bi);
      if (blk == nullptr)
        continue;
      for (const minsn_t *mi = blk->head; mi != nullptr; mi = mi->next)
      {
        if (!is_jcc_opcode(mi->opcode))
          continue;
        const mop_t *lhs = nullptr;
        const mop_t *rhs = nullptr;
        if (mi->opcode == m_jcnd)
        {
          if (mi->l.t != mop_d || mi->l.d == nullptr || !is_compare_opcode(mi->l.d->opcode))
            continue;
          lhs = &mi->l.d->l;
          rhs = &mi->l.d->r;
        }
        else
        {
          lhs = &mi->l;
          rhs = &mi->r;
        }
        if (lhs == nullptr || rhs == nullptr)
          continue;
        const mop_t *var = nullptr;
        int64_t bound = 0;
        if (lhs->t == mop_n && lhs->nnn != nullptr)
        {
          bound = (int64_t)lhs->nnn->value;
          var = rhs;
        }
        else if (rhs->t == mop_n && rhs->nnn != nullptr)
        {
          bound = (int64_t)rhs->nnn->value;
          var = lhs;
        }
        else
        {
          continue;
        }
        if (bound <= 0 || var == nullptr)
          continue;
        if (var->t == mop_r)
          reg_bounds_[var->r] = bound;
        else if (var->t == mop_l && var->l != nullptr)
          lvar_bounds_[var->l->idx] = bound;
      }
    }
  }

  // ------------------------------------------------------------------ terms

  Term eval(const mop_t &op, int depth)
  {
    Term t;
    if (depth > 8)
      return t;

    switch (op.t)
    {
      case mop_n:
        if (op.nnn == nullptr)
          return t;
        t.kind = Term::Kind::Const;
        t.const_value = (int64_t)op.nnn->value;
        return t;

      case mop_a:
      {
        if (op.a == nullptr)
          return t;
        const mop_t &w = *op.a;
        if (w.t == mop_l && w.l != nullptr)
        {
          const lvar_t &v = w.l->var();
          if (!v.is_stk_var())
            return t;
          t.kind = Term::Kind::Frame;
          t.frame_base = (int64_t)v.get_stkoff();
          t.frame_field = (int64_t)w.l->off;
          t.lvar_idx = w.l->idx;
          t.from_lvar_offset = w.l->off != 0;
          return t;
        }
        if (w.t == mop_S && w.s != nullptr)
        {
          t.kind = Term::Kind::Frame;
          t.frame_base = (int64_t)w.s->off;
          return t;
        }
        return t;
      }

      case mop_r:
      {
        t.kind = Term::Kind::Index;
        auto it = reg_bounds_.find(op.r);
        if (it != reg_bounds_.end())
        {
          t.index_has_bound = true;
          t.index_bound = it->second;
        }
        return t;
      }

      case mop_l:
      {
        if (op.l == nullptr)
          return t;
        t.kind = Term::Kind::Index;
        auto it = lvar_bounds_.find(op.l->idx);
        if (it != lvar_bounds_.end())
        {
          t.index_has_bound = true;
          t.index_bound = it->second;
        }
        return t;
      }

      case mop_d:
      {
        if (op.d == nullptr)
          return t;
        const minsn_t &sub = *op.d;
        switch (sub.opcode)
        {
          case m_add:
          {
            const Term a = eval(sub.l, depth + 1);
            const Term b = eval(sub.r, depth + 1);
            if (a.kind == Term::Kind::Frame && b.kind == Term::Kind::Const)
              return with_field(a, b.const_value);
            if (a.kind == Term::Kind::Const && b.kind == Term::Kind::Frame)
              return with_field(b, a.const_value);
            if (a.kind == Term::Kind::Frame && b.kind == Term::Kind::Index)
              return with_index(a, b);
            if (a.kind == Term::Kind::Index && b.kind == Term::Kind::Frame)
              return with_index(b, a);
            if (a.kind == Term::Kind::Const && b.kind == Term::Kind::Const)
            {
              Term r;
              r.kind = Term::Kind::Const;
              r.const_value = a.const_value + b.const_value;
              return r;
            }
            return t;
          }
          case m_sub:
          {
            const Term a = eval(sub.l, depth + 1);
            const Term b = eval(sub.r, depth + 1);
            if (a.kind == Term::Kind::Frame && b.kind == Term::Kind::Const)
              return with_field(a, -b.const_value);
            return t;
          }
          case m_mul:
          {
            const Term a = eval(sub.l, depth + 1);
            const Term b = eval(sub.r, depth + 1);
            if (a.kind == Term::Kind::Const && b.kind == Term::Kind::Index)
              return with_stride(b, a.const_value);
            if (a.kind == Term::Kind::Index && b.kind == Term::Kind::Const)
              return with_stride(a, b.const_value);
            if (a.kind == Term::Kind::Const && b.kind == Term::Kind::Const)
            {
              Term r;
              r.kind = Term::Kind::Const;
              r.const_value = a.const_value * b.const_value;
              return r;
            }
            return t;
          }
          case m_shl:
          {
            const Term a = eval(sub.l, depth + 1);
            const Term b = eval(sub.r, depth + 1);
            if (a.kind == Term::Kind::Index && b.kind == Term::Kind::Const && b.const_value >= 0
                && b.const_value < 32)
              return with_stride(a, (int64_t)1 << b.const_value);
            if (a.kind == Term::Kind::Const && b.kind == Term::Kind::Const)
            {
              Term r;
              r.kind = Term::Kind::Const;
              r.const_value = a.const_value << b.const_value;
              return r;
            }
            return t;
          }
          // Sign/zero extension and the low/high halves of a pair are transparent for an address.
          case m_xds:
          case m_xdu:
          case m_low:
          case m_high:
            return eval(sub.l, depth + 1);
          default:
            return t;
        }
      }

      default:
        return t;
    }
  }

  static Term with_field(Term frame, int64_t delta)
  {
    frame.frame_field += delta;
    return frame;
  }

  static Term with_index(Term frame, const Term &index)
  {
    frame.has_index = true;
    frame.stride = index.stride;
    frame.index_is_const = index.index_is_const;
    frame.index_const = index.index_const;
    frame.index_has_bound = index.index_has_bound;
    frame.index_bound = index.index_bound;
    return frame;
  }

  static Term with_stride(Term index, int64_t factor)
  {
    index.stride *= factor;
    return index;
  }

  // ------------------------------------------------------------------ records

  void push_access(const Term &addr, uint32_t size, FrameAccessKind kind,
                   const std::optional<trex::Variable> &value_var, uint64_t il_pc, uint8_t operand)
  {
    if (addr.kind != Term::Kind::Frame)
      return;
    FrameAccess a;
    a.base_offset = addr.frame_base;
    a.field_offset = addr.frame_field;
    a.size = size;
    a.kind = kind;
    a.il_pc = il_pc;
    a.operand = operand;
    a.lvar_idx = addr.lvar_idx;
    a.from_lvar_offset = addr.from_lvar_offset;
    if (addr.has_index)
    {
      a.stride = addr.stride;
      if (addr.index_is_const)
        a.index_const = addr.index_const;
      else
        a.has_index = true;
      if (addr.index_has_bound)
        a.index_bound = addr.index_bound;
    }
    a.value_var = value_var;
    if (kind == FrameAccessKind::DirectWrite && src_is_const_)
    {
      a.value_is_const = true;
      a.value_const = src_const_;
    }
    out_.accesses.push_back(std::move(a));
  }

  void record_address_taken(const mop_t &op, uint64_t il_pc, uint8_t operand,
                            FrameAccessKind kind)
  {
    const Term t = eval(op, 0);
    if (t.kind != Term::Kind::Frame)
      return;
    FrameAccess a;
    a.base_offset = t.frame_base;
    a.field_offset = t.frame_field;
    a.size = 0;
    a.kind = kind;
    a.il_pc = il_pc;
    a.operand = operand;
    a.lvar_idx = t.lvar_idx;
    a.from_lvar_offset = t.from_lvar_offset;
    out_.accesses.push_back(std::move(a));
  }

  // ------------------------------------------------------------------ walking

  void observe_insn(const minsn_t &ins)
  {
    last_begin_ = out_.accesses.size();
    const uint64_t il_pc = (uint64_t)(ins.ea == BADADDR ? 0 : ins.ea);
    const bool is_store = ins.opcode == m_stx;
    const bool is_load = ins.opcode == m_ldx;

    src_is_const_ = ins.l.t == mop_n && ins.l.nnn != nullptr;
    src_const_ = src_is_const_ ? (uint64_t)ins.l.nnn->value : 0;

    if (ins.opcode == m_call)
    {
      observe_call(ins, il_pc);
      return;
    }

    if (is_store)
    {
      // `stx value, seg, addr`
      observe_address_operand(ins.d, FrameAccessKind::DirectWrite, il_pc, 0,
                              il_var_of(ins.l, ins.l.size), ins.l.size);
      observe_operand(ins.l, Role::Src, 1, il_pc, 0);
      return;
    }
    if (is_load)
    {
      // `ldx dst, seg, addr`
      observe_address_operand(ins.r, FrameAccessKind::DirectRead, il_pc, 2,
                              il_var_of(ins.d, ins.d.size), ins.d.size);
      observe_operand(ins.d, Role::Dest, 0, il_pc, 0);
      return;
    }

    observe_operand(ins.d, Role::Dest, 0, il_pc, 0);
    observe_operand(ins.l, Role::Src, 1, il_pc, 0);
    observe_operand(ins.r, Role::Src, 2, il_pc, 0);
  }

  void observe_address_operand(const mop_t &op, FrameAccessKind kind, uint64_t il_pc,
                               uint8_t operand, const std::optional<trex::Variable> &value_var,
                               int value_size)
  {
    const Term t = eval(op, 0);
    if (t.kind != Term::Kind::Frame)
      return;
    // The size that matters is the size of the value that was read or written, not the size of the
    // address operand (which is a pointer).
    const uint32_t size = value_size > 0 ? (uint32_t)value_size : 0;
    push_access(t, size, kind, value_var, il_pc, operand);
  }

  void observe_operand(const mop_t &op, Role role, uint8_t operand, uint64_t il_pc, int depth)
  {
    if (role == Role::Skip || depth > 8)
      return;

    switch (op.t)
    {
      case mop_l:
      {
        if (op.l == nullptr)
          return;
        const lvar_t &v = op.l->var();
        if (!v.is_stk_var())
          return;
        Term t;
        t.kind = Term::Kind::Frame;
        t.frame_base = (int64_t)v.get_stkoff();
        t.frame_field = (int64_t)op.l->off;
        t.lvar_idx = op.l->idx;
        t.from_lvar_offset = op.l->off != 0;
        push_access(t,
                    op.size > 0 ? (uint32_t)op.size : 0,
                    role == Role::Dest ? FrameAccessKind::DirectWrite : FrameAccessKind::DirectRead,
                    il_var_of(op, op.size),
                    il_pc,
                    operand);
        return;
      }

      case mop_S:
      {
        if (op.s == nullptr)
          return;
        Term t;
        t.kind = Term::Kind::Frame;
        t.frame_base = (int64_t)op.s->off;
        push_access(t,
                    op.size > 0 ? (uint32_t)op.size : 0,
                    role == Role::Dest ? FrameAccessKind::DirectWrite : FrameAccessKind::DirectRead,
                    il_var_of(op, op.size),
                    il_pc,
                    operand);
        return;
      }

      case mop_a:
        // `&local` in a value position: the address itself is the value, so no bytes of the local
        // are read. This is the evidence that the slot is an object.
        record_address_taken(op, il_pc, operand, FrameAccessKind::AddressTaken);
        return;

      case mop_d:
      {
        if (op.d == nullptr)
          return;
        const minsn_t &sub = *op.d;
        // A memory operand inlined into another instruction (`add [ss.2:(&v + 4*i)].4, ...`) is a
        // nested load or store: its address is an address, and the size that matters is the size
        // of the value, not of the address.
        if (sub.opcode == m_ldx)
        {
          observe_address_operand(sub.r, FrameAccessKind::DirectRead, il_pc, operand,
                                  il_var_of(sub.d, sub.d.size), sub.d.size);
          return;
        }
        if (sub.opcode == m_stx)
        {
          observe_address_operand(sub.d, FrameAccessKind::DirectWrite, il_pc, operand,
                                  il_var_of(sub.l, sub.l.size), sub.l.size);
          return;
        }
        observe_operand(sub.d, role, operand, il_pc, depth + 1);
        observe_operand(sub.l, role, operand, il_pc, depth + 1);
        observe_operand(sub.r, role, operand, il_pc, depth + 1);
        return;
      }

      case mop_p:
        if (op.pair == nullptr)
          return;
        observe_operand(op.pair->lop, role, operand, il_pc, depth + 1);
        observe_operand(op.pair->hop, role, operand, il_pc, depth + 1);
        return;

      default:
        return;
    }
  }

  void observe_call(const minsn_t &ins, uint64_t il_pc)
  {
    if (ins.d.t != mop_f || ins.d.f == nullptr)
      return;

    const mcallinfo_t &ci = *ins.d.f;
    FrameCall call;
    call.il_pc = il_pc;
    if (ci.callee != BADADDR)
    {
      call.callee_ea = (uint64_t)ci.callee;
      qstring name;
      if (get_func_name(&name, ci.callee) > 0)
        call.callee = name.c_str();
    }

    for (size_t i = 0; i < ci.args.size(); ++i)
    {
      const Term t = eval(ci.args[i], 0);
      if (t.kind != Term::Kind::Frame)
        continue;
      FrameAccess a;
      a.base_offset = t.frame_base;
      a.field_offset = t.frame_field;
      a.size = 0;
      a.kind = FrameAccessKind::CallAddress;
      a.il_pc = il_pc;
      a.lvar_idx = t.lvar_idx;
      a.from_lvar_offset = t.from_lvar_offset;
      out_.accesses.push_back(std::move(a));
      call.frame_args.emplace_back(i, t.frame_base + t.frame_field);
    }

    const std::string lower_callee = lower(call.callee);
    const bool is_copy = lower_callee.find("memcpy") != std::string::npos
                      || lower_callee.find("memmove") != std::string::npos;
    const bool is_fill = lower_callee.find("memset") != std::string::npos;
    if (is_copy || is_fill)
    {
      call.is_bulk = true;
      auto frame_of = [&](size_t i) -> std::optional<int64_t> {
        if (i >= ci.args.size())
          return std::nullopt;
        const Term t = eval(ci.args[i], 0);
        if (t.kind != Term::Kind::Frame)
          return std::nullopt;
        return t.frame_base + t.frame_field;
      };
      auto const_of = [&](size_t i) -> std::optional<uint64_t> {
        if (i >= ci.args.size())
          return std::nullopt;
        const Term t = eval(ci.args[i], 0);
        if (t.kind != Term::Kind::Const || t.const_value <= 0)
          return std::nullopt;
        return (uint64_t)t.const_value;
      };
      call.dst_offset = frame_of(0);
      if (is_copy)
        call.src_offset = frame_of(1);
      call.size = const_of(2);
    }

    if (!call.frame_args.empty() || call.is_bulk)
      out_.calls.push_back(std::move(call));
  }

  mba_t *mba_;
  StackFrame &out_;
  std::map<mreg_t, int64_t> reg_bounds_;
  std::map<int, int64_t> lvar_bounds_;
  size_t last_begin_ = 0;
  /// Whether the instruction's source operand is a literal constant (`mov #0, a@4`).
  bool src_is_const_ = false;
  uint64_t src_const_ = 0;
};

} // namespace

struct FrameObserver::Impl
{
  Observer observer;
  Impl(mba_t *mba, StackFrame &out) : observer(mba, out) {}
};

FrameObserver::FrameObserver(mba_t *mba, StackFrame &out)
  : impl_(std::make_unique<Impl>(mba, out))
{
}

FrameObserver::~FrameObserver() = default;

void FrameObserver::prepare()
{
  impl_->observer.prepare();
}

void FrameObserver::observe(const minsn_t &ins)
{
  impl_->observer.observe(ins);
}

void FrameObserver::attach(const std::vector<trex::Instruction> &emitted)
{
  impl_->observer.attach(emitted);
}

trex::interproc::StackFrame collect_stack_frame(mba_t *mba, size_t func_index,
                                                const std::string &func_name)
{
  StackFrame frame;
  frame.func_index = func_index;
  frame.func_name = func_name;
  if (mba != nullptr)
  {
    Observer observer(mba, frame);
    observer.run();
  }
  return frame;
}

} // namespace trex::ida
