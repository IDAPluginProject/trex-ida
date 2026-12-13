# Stack-local aggregate reconstruction for trexida — research note and design

**Scope.** trexida recovers structural types for the variables of a stripped binary and writes C
types back into the IDA database. Today it recovers aggregates only for values reached through a
*pointer* (TRex's co-location analysis). A struct or array that lives **in the stack frame** and is
touched by direct `base+offset` accesses produces no co-location constraint, so it is typed as a
scalar or — worse — as a size-only placeholder. This note (a) measures that gap, (b) shows exactly
which signal the Hex-Rays microcode still contains, (c) surveys the literature that bears on the
problem, (d) **formalizes** a stack-frame aggregate analysis in the style of the TRex paper
(observations → constraint rules → phases → soundness/impossibility → configuration), and (e)
specifies an implementation plan for this repository.

**Method.** Everything below is grounded in this repository's code and in measurements taken with
the deployed plugin (`trexida` v0.3.0, built 2026-11-28) under IDA 9.5 / decompiler 9.5.0.261009,
head-less (`idat.exe -A`). Two fixtures were used: the repository's `tests/e2e/fixture.c` and a new
`stack_arrays.c` (loop-indexed arrays, `memcpy`/`memset`, a negative control). Papers were fetched
and read, not cited from memory; §9 records what was re-checked and what could not be.

**Status.** Research + design only. No repository file is changed by this note.

---

## 1. Summary

| Question | Answer |
|---|---|
| Can a stack struct be recovered today? | Only through the pointer path (`&local` → callee). Direct frame accesses yield nothing: every stack row of `fixture.exe`'s `main` is a **size-only placeholder** (§2.2). |
| Is the information still in the microcode? | Yes, and completely: `MMAT_LVARS` carries the object base, the field offset, the stride, the index variable, the access size and the loop bound (§3). |
| Why is it lost? | One lifter gap: `&local` operands whose wrapped `mop_l` has `size == -1` fall back to `UnderspecifiedOutputModification` (§3.3), which destroys base *and* field offset; the co-location analysis then has no pointer-typed base to work from (§2.4). |
| Are arrays recoverable? | Yes. Loop-indexed accesses give the stride (the constant multiplier) and, with field offsets inside the element, arrays **of structs**. `memcpy`/`memset` give extent and object identity but no element boundaries (§3.2, §3.4). |
| Is a *sized* array installable? | Yes: `type_plan` and `ida_types` already parse `T[N]` and call `create_array(base, n)`; only the printer never emits it (§2.5). |
| Is the problem decidable? | No — two C programs with identical machine code and different frame layouts exist (§5.9). The design therefore refuses to merge without evidence, exposes the choice as flags, and reports confidence. |

---

## 2. Measured baseline

### 2.1 Probe setup

```
idat.exe -A -L<log> -S<probe.py> tests/e2e/fixture.exe     # TREXIDA_PROBE_EA=0x140001020 (main)
idat.exe -A -L<log> -S<probe.py> stack_arrays_od.exe       # /Od build; /O2 folds the arrays away
```

Per function the probes print the Hex-Rays lvars (`name`, `stkoff`, `width`, `type`, `is_stk_var`,
`is_used_byref`), the `MMAT_LVARS` microcode (`minsn_t::dstr()` plus operand kinds/sizes), and then
drive the plugin: op 1 (reconstruct), op 5 (export), op 6 (dump IL).

### 2.2 Stack objects in `main` (`tests/e2e/fixture.c`)

Source: `struct node n2 = {2,0}; struct node n1 = {1,&n2}; struct pair ps[2] = {{1,2,3},{4,5,6}};`

| Source object | Frame offset / size | Hex-Rays lvars | TRex today (`.trex.vars.tsv`) |
|---|---|---|---|
| `n2` | 32 / 16 | `v8` w=16 `_QWORD[2]`, byref | `var48 → int128_t` |
| `n1` | 48 / 16 | `v9` w=16 `_QWORD[2]`, byref | `var38 → int128_t` |
| `ps[0]` | 64 / 16 | `v10` 8 B, `v11` 4 B, `v12` 4 B | `uint64_t`, `int32_t`, `int32_t` |
| `ps[1]` | 80 / 16 | `v13` 8 B, `v14` 4 B, `v15` 4 B | `uint64_t`, `int32_t`, `int32_t` |

The lifted IL for `main` contains **10 stack accesses, all plain `Copy` into
`Varnode{as=2,off,sz}`** — no `Load`/`Store`, no `IntAdd(base,const)`, no stack reads. The struct
`t3 { int32_t field_0; t3* field_8; }` *is* recovered, but only on the pointer path (`get_last`'s
`rcx0`/`result`, `main`'s `rdi1`). `n1.next = &n2` degrades to `UnderspecifiedOutputModification`
(54 fallbacks over the lifted set).

**Every stack row above is a size-only placeholder, not an inference result.** Mechanism:
`SSA::get_matching_variables_for` compares IL variables by exact equality
(`src/trex/ssa.cpp:570-585`), so the row's `varnode(stack,48,16)` — a width no instruction uses —
resolves to nothing; `serialize_structural_types` then files it under
`non_matching_sized_external_variables` and, because
`allow_outputting_size_only_types_based_on_input` defaults to `true`
(`include/trex/inference_config.hpp:56`), emits a fresh type whose only content is
`upper_bound_size` (`src/trex/structural_serialize.cpp:505-527`). 16 bytes round to `int128_t`.

### 2.3 Stack arrays (`stack_arrays.c`, `/Od`)

| Function | Source | Hex-Rays lvar | Note |
|---|---|---|---|
| `loop_fill_const` | `uint32_t a[8]` (32 B) | `v4` stkoff 16, **w=40 `_DWORD[10]`** | element size right, count over-approximated |
| `loop_fill_var` | `uint32_t a[16]` (64 B) | `v5` stkoff 16, **w=72 `_DWORD[18]`** | idem |
| `struct_array_loop` | `struct S a[4]` (64 B) | `v2` stkoff 16, **w=56 `_DWORD[14]`** + stray `v3` w=4 at 76 | lvar partition is *wrong*, not just wide |
| `memcpy_array` | `src[8]`, `dst[8]` | `Src` w=32 `_DWORD[8]` byref, `v2` **w=40 `_DWORD[10]`** byref | |
| `memset_array` | `uint32_t a[8]` | `v1` stkoff 32, **w=40 `_DWORD[10]`** byref | |

So Hex-Rays's own lvar type is a usable **prior for element size and arrayness**, and an
unreliable statement about extent and count. Region discovery must be able to grow and shrink
past lvar boundaries.

### 2.4 Why the core cannot see it (code facts, all re-read)

| Fact | Location |
|---|---|
| Stack lvar reference → `Variable::varnode(SPACE_STACK, stkoff + ref.off, sz)` | `src/frontends/ida/ida_lift.cpp:155-156` |
| `mop_S` → `varnode(SPACE_STACK, s->off, sz)` | `ida_lift.cpp:177-183` |
| `mop_a` (`&local`) in value position → `dest_varnode(wrapped)`, i.e. **the local's varnode, not its address**; falls back when the wrapped operand has no size | `ida_lift.cpp:382-392` |
| `mop_a` in address position → `ASLocation` of the wrapped varnode | `ida_lift.cpp:325-334` |
| …so `*(&v)` and "dereference the pointer spilled in slot `v`" lift to the **same** IL shape `Deref{addr=(stack,off)}`; the IL cannot tell them apart (§3.6) | `ida_lift.cpp:300-340`; measured 28 `Deref@1,sz=8{as=2,off=96/104}`, all of the spilled-pointer kind |
| The frontend never emits `Variable::stack_variable`; `stack_pointer` is a dummy (`$TREX_NO_STACK_POINTER` at an unallocatable unique id) | `grep` over `src/frontends/ida` (no hit); `ida_lift.cpp:1705-1709` |
| Rows/varmap are built from `mba_->vars` only (`!v.used() \|\| v.name.empty()` skipped); raw `mop_S` slots get no row | `ida_lift.cpp:1205-1239` |
| `Variable` equality includes **size** — one frame field can own several SSA variables | `src/trex/il.cpp:318-319` |
| Co-location walks back only through `IntAdd`/`IntSub`; with one constant side it needs the other side's type to have `pointer_to`, otherwise it records a `NonConstantOffsetDeref` against a *constant* base | `src/trex/starts_at_analysis.cpp:141-236` |
| Both addends non-constant → needs exactly one pointer-typed side; both pointers or both non-pointers are **skipped** | `starts_at_analysis.cpp:207-236` |
| Aggregate bases: `OffsetDeref` with `offset != 0`, plus every `NonConstantOffsetDeref` base — **offset 0 is never a base** | `starts_at_analysis.cpp:327-347` |
| `SquishySize`: same start ⇒ longer wins; shorter new size ⇒ split; neighbour clash ⇒ split; any negative offset ⇒ no aggregate at all; `non_constant_access` with a single size at offset 0 ⇒ array | `src/trex/aggregate_types.cpp:70-150`, `:218-260` |
| `StructuralType::colocated_struct_fields` keys are **non-zero** offsets | `include/trex/structural.hpp:146` |
| The core has no notion of a memory *region*: everything is keyed by SSA variable; `ASLocation` is consumed only by SSA/dataflow | `include/trex/aslocation.hpp`, `src/trex/ssa.cpp` |
| `mop_sc` (scattered `reg+const`) in operand position ⇒ `UnderspecifiedOutputModification` | `ida_lift.cpp:429-435` |

### 2.5 Sized arrays downstream

`CType::make_fixed_array` exists (`include/trex/c_types.hpp:162`) and `CType::Kind::FixedSizeArray`
round-trips (`src/trex/c_types.cpp:706-730`), but **nothing calls `make_fixed_array`**: the printer
only emits `head_name + "[]"` (`src/trex/c_type_printer.cpp:403,425,442`). The consumers are ready:

* `src/plugin/type_plan.cpp:95` `fixed_array(spelling)` parses `T[N]`;
* `src/plugin/ida_types.cpp:217` resolves `T[N]` with `create_array(base, n)`;
* `ida_types.cpp:225-233` resolves `T[]` with the count taken from the observed width.

`StructuralTypes::convert_to_array` logs *"TODO: Converting a struct to an array. Unclear
implications"* when the type already has co-located fields (`src/trex/structural.cpp:1243-1251`) —
so arrays **of structs** must be produced by wrapping an element type at the plan level, never by
converting an already-built aggregate.

---

## 3. What the microcode still contains

### 3.1 Direct accesses

`mov #0.4, i.4` / `stx …, ss.2, (&(v4).8 + …)` — a direct frame access is a `mop_l` (lvar
reference, possibly with `ref.off`) or a `mop_S` (raw stack varnode). Offset and size are exact;
no pointer exists, so nothing reaches co-location.

### 3.2 Loop-indexed accesses — the whole affine shape survives

`sub_140001110` (`struct S a[4]`, `MMAT_LVARS`), verbatim:

```
blk3 0x140001137  stx xds.8(i.4), ss.2, (&(v2).8    + (#0x10.8 * xds.8(i.4)))   ; a[i].a
blk3 0x140001149  stx (i.4+#1.4), ss.2, (&(v2@8).8  + (#0x10.8 * xds.8(i.4)))   ; a[i].b
blk3 0x14000115b  stx (i.4+#2.4), ss.2, (&(v2@12).8 + (#0x10.8 * xds.8(i.4)))   ; a[i].c
blk2 0x140001129  jge i.4, #4.4, @4                                              ; trip count 4
blk4 0x14000117c  add v2@32.8, xdu.8(v3.4)                                       ; a[2].a
```

Operand tree of the address (from the operand probe):

```
D = mop_d(size=8) { l: mop_a(size=8) a-> mop_l(size=-1) off=8
                  ; r: mop_d(size=8) { l: mop_n(size=8)                 ; #0x10.8  = stride
                                   ; r: mop_d { l: mop_l(size=4)        ; xds.8(i.4) = index
                                             ; r: mop_z } } } }
```

Everything needed is present: **object base** (`v2`), **field offset** folded into the lvar
reference (`v2@8`, `v2@12`), **stride** (the multiplier `#0x10.8`), **index variable** (`i.4`),
**access size**, and the **loop bound** (`#4.4`). For `loop_fill_const` the stride is `#4.8`.

### 3.3 Address-of locals — the measured lifter gap

`mop_a` wraps a `mop_l` whose **`size == -1`** while the outer `mop_a` has `size == 8`.
`load_value(mop_a)` calls `dest_varnode(wrapped)`, which passes the *wrapped* operand's size to
`lvar_location`; `sz <= 0` ⇒ `nullopt` ⇒ `note_fallback("unmappable operand")` ⇒
`UnderspecifiedOutputModification`. The emitted IL keeps only the stride:

```
t3 = UnderspecifiedOutputModification          ; base  (&v2@8) LOST
t4 = IntMult($16u8, IntSext(stack[0]))         ; stride + index survive
t2 = IntAdd(t3, t4)
Store Deref{as=3,off=2} <- t6
```

With an opaque base, `starts_at_analysis` has no pointer-typed addend and records nothing
(§2.4). Two distinct defects: (i) the NOSIZE fallback loses base **and** field offset; (ii) even
when the size is available, `load_value(mop_a)` returns the local's **varnode**, i.e. it models
`&v` as *the value of* `v` — wrong for pointer arithmetic, and the reason a side table is the
robust fix.

### 3.4 Bulk copies

`memcpy(dst, src, 32)` survives as `CallWithFallthrough MCA(0x14000e380)` with IDA's own prototype
on the callee side (`Src arg const void *`, `Size arg size_t`) and, on the caller side, `&dst`,
`&src` and the constant 32. `memset` has the same shape (`rcx0`, `dl0`, `r8_0`). Lifting the
`memcpy` body yields 16-byte SSE `Load`/`Store` pairs at `base+16k` — bulk accesses that must be
**excluded** from field inference, or a 32-byte array shatters into two fake 16-byte fields.

### 3.5 Hex-Rays lvars as a prior

See §2.3: element size and arrayness are informative; extent and count are not. The lvar also
carries `is_used_byref`, which is the cheapest available evidence that a frame range is one object.

### 3.6 Stack-space dereferences are ambiguous in the IL

`address_location` maps *any* address operand to a location, so two different microcode shapes
produce byte-identical IL:

| Microcode | Meaning | Emitted IL |
|---|---|---|
| `m_ldx … , mop_a(&(v))` | access **at frame offset** `v` | `Load(Deref{ram, sz, stack, v})` |
| `m_ldx … , mop_S/mop_l(slot)` | access at the **address held in** `slot` | `Load(Deref{ram, sz, stack, slot})` |

The second shape is the one actually observed — 28 `Deref@1,sz=8{as=2,off=96/104}` in the probed
CRT functions, each preceded by a spill such as `Copy stack[96] ← stack[1480]`. Treating those as
frame-offset accesses would invent fields at offsets that were never touched, so the region
builder must only accept the `mop_a`-derived kind, and the side table must record which operand
kind produced each dereference.

---

## 4. Literature

| Work | Mechanism | What transfers here |
|---|---|---|
| **TRex** (Bosamiya, Woo, Parno, USENIX Sec '25) | structural types = observed behaviours; co-location (`OffsetDeref`/`NonConstantOffsetDeref`); squishy aggregate sizes; type rounding as minimum cover | the whole downstream pipeline; its framing that aggregate analysis is impossible in general and must be "opportunistically non-conservative" with flags; Fig. 1c — colocation on the stack can be intentional *or* incidental |
| **TIE** (Lee, Avgerinos, Brumley, NDSS '11) | constraint-based subtyping over BIL | *"directly accessing structure fields is indistinguishable from accessing local variables on the stack. Therefore, we use the access via pointers as a hint"* (p. 11), with the constraint `τe1 <: ptr({0 : Tα, [e2] : Tβ})` — exactly the evidence rule E2/E3 below |
| **WYSINWYX** (Balakrishnan & Reps, TOPLAS '07) | VSA + Aggregate Structure Identification: atoms, data-access constraints, strided intervals → arrays (`SI2ASI`), hierarchical a-locs, VSA↔ASI iteration | the squishy/atom resolution rules we already port; §4.8's pragmatics — *suppress memcpy-like and frame-fill accesses*, threshold the number of locations per operand — are directly applicable; its VSA is **not** needed here because frame offsets are absolute |
| **DIVINE** (Balakrishnan & Reps, SAS '07) | variable recovery by iterating VSA | the notion that variable *boundaries* must be recovered before types; we get boundaries from the decompiler instead |
| **ElWazeer, Anand, Kotha, Smithson, Barua** (PLDI '13) | variable + data-type detection in a binary rewriter; "abstract stack frames", regions as byte arrays | declaring a structure from "constant added to a pointer" hints, arrays with an element size, merging overlapping arrays — the closest engineering precedent for a frame-region pass |
| **RecStruct** (Chen et al., USENIX Sec '26) | SemaLogs (LOC/DEREF/REF/CALL), TDG, **stack-driven union-find**; `DataDref` vs `LinkDref`; priority merge | stack frames as a layout node (`LOC(frame, size, kind: StackFrame)`); LinkDref iff the dereferenced value is symbolic **and** the access size equals the pointer width; conflict priorities DataDref $10^5$ > LinkDref $10^3$ > Reference $10^1$; budgeted exploration ($D{=}10, R{=}10, C{=}50$); measured **13–18 % of struct types are stack-only** (binutils 13.0 %, coreutils-O1 18.4 %, O2 18.3 %, O3 17.1 %) — i.e. an inter-procedural-only evaluation structurally cannot see them |
| **OSPREY** (Zhang et al., S&P '21) | probabilistic variable/structure recovery over BDA | its motivating example is literally a stack-inlined struct accessed both directly and through a pointer; hint taxonomy (data-flow, point-to, unified access) is the right shape for evidence weights |
| **Howard** (Slowinska et al., NDSS '11), **MemPick** (Haller et al., CCS '13) | dynamic field-boundary recovery from access patterns | the idea that access *patterns* delimit fields; dynamic, so only the rule shape transfers |
| **XTRIDE** (CODASPY '26), **DIRTY** (CCS '20), **STRIDE**, **TYGR** (USENIX Sec '24), **ReSym** (CCS '24) | learned layout/type recovery | evaluation practice: the **DIRT** dataset and layout-level scoring; none of them is a substitute for the static pass |
| **Arefin et al.** (Automated Software Engineering, 2026) | survey of type recovery in stripped binaries | taxonomy; states that IDA derives stack frames and stack variables from stack-pointer analysis, and that Howard covers stack *and* heap (secondary source) |

Two claims that could **not** be verified and are therefore not relied upon: the SURE '25
*Benchmarking Binary Type Inference Techniques in Decompilers* definition of a variable as "a unique
offset within a function's stack frame" (ACM returned HTML, no PDF), and the ASPLOS '24 *What You
Trace is What You Get: Dynamic Stack-Layout Recovery for Binary Recompilation* (PDF fetch failed).
Both are cited here as titles/venues only.

---

## 5. Formalization

The style follows TRex §3: observations are *behaviours*, the analysis is a set of **constraint
rules** over them, each phase is a monotone computation, and every non-conservative step is an
explicit, flag-guarded assumption.

### 5.1 Setting

Fix a function $f$ whose Hex-Rays microcode is taken at `MMAT_LVARS`. Frame offsets are
**decompiler (vd) stack offsets**, absolute within $f$; no stack-pointer tracking is required
(the frontend deliberately has none, §2.4). $\mathcal{A}_f$ is the set of *frame observations*
extracted from $f$'s microcode.

### 5.2 Observations

$$o \;=\; (\mathit{base},\ \mathit{field},\ \mathit{stride},\ \mathit{idx},\ \mathit{sz},\ \kappa,\ v,\ \pi)$$

* $\mathit{base} \in \mathbb{Z}$ — absolute frame offset of the object base (`lvar.get_stkoff()`
  for `mop_l`, `s->off` for `mop_S`);
* $\mathit{field} \in \mathbb{Z}$ — constant displacement inside the object (`lvar_ref.off` plus
  any constant term of the address chain);
* $\mathit{stride} \in \mathbb{Z}_{\ge 0} \cup \{\bot\}$ — constant multiplier of the index term;
* $\mathit{idx}$ — IL variable of the index term, or $\bot$;
* $\mathit{sz} \in \mathbb{N}$ — bytes touched;
* $\kappa \in \{\mathsf{R},\mathsf{W},\mathsf{DR},\mathsf{DW},\mathsf{A},\mathsf{C}\}$ — direct
  read/write, dereference read/write, address-taken, call-argument address;
* $v$ — the SSA variable carrying the value (used for typing), $\pi$ — the IL PC.

Every observation normalises to the affine address

$$\mathrm{addr}(o) \;=\; \mathit{base} + \mathit{field} + \mathit{stride}\cdot\mathit{idx}$$

which is exactly the shape measured in §3.2 (`&(v2@8) + (#0x10.8 * xds.8(i.4))`).

### 5.3 Regions

A **region** $R = [\mathit{lo},\mathit{hi}) \subseteq \mathbb{Z}$ is a set of frame bytes
hypothesised to be one object. Regions are produced by evidence, not by lvar boundaries:

| Id | Evidence | Strength | Source |
|---|---|---|---|
| E1 | direct access at $\mathit{base}+\mathit{field}$ | weak (TIE: indistinguishable from independent locals) | `mop_l` / `mop_S` |
| E2 | address of a frame location is taken | medium (TIE's pointer hint) | `mop_a`, `CVAR_BYREF` |
| E3 | stride-bearing access rooted at $\mathit{base}$ | medium-strong (an index must stay inside one object) | §3.2 |
| E4 | constant-size bulk copy over a frame range | strong for extent and identity | §3.4 |
| E5 | Hex-Rays lvar (`stkoff`, `width`, `type`) | weak; measured to over-approximate (§2.3) | `mba_->vars` |
| E6 | the callee of a call whose argument 0 is a frame address is a member of a known library class | strong for *identity*, and the layout then follows as a library fact (§5.10) | `FrameCall::callee` + `stl_prior.cpp` |
| E7 | the callee's parameter has a recovered pointee layout | medium; the layout was inferred for another object, so it is transferred | `CallSite` / `FunctionInterface` (§11.7) |

### 5.4 Field layouts

For a region $R$ of size $|R| = \mathit{hi}-\mathit{lo}$, a **layout** is a partial map

$$\Lambda_R \;:\; \mathbb{N} \rightharpoonup (\mathbb{N} \times \mathcal{T} \times \mathsf{Pad})$$

(offset relative to $\mathit{lo}$ → size, structural-type index, padding flag), subject to

* **(L1) squishy resolution** — identical starts: the longer observation wins and the shorter one
  splits off a remainder; a neighbour clash splits the neighbour. This is `SquishySize`'s rule,
  reused verbatim (`aggregate_types.cpp:70-150`).
* **(L2) full coverage** — $\Lambda_R$ plus padding covers $[0,|R|)$ with no hole and no overlap.
* **(L3) no zero-width members** — a member that would be zero-width is absorbed into a gap
  (`type_plan`'s rule).
* **(L4) head convention** — the type at offset 0 is the aggregate's *own* type and the field map
  keys are non-zero offsets, matching `StructuralType::colocated_struct_fields`
  (`structural.hpp:146`) and `type_plan`'s head-member rule (`type_plan.cpp:290-305`).

### 5.5 Array hypotheses

An array hypothesis for $R$ is $(e, n, \Lambda_e)$ — element size, count, element layout —
accepted when

* **(A1)** every stride-bearing observation in $R$ has $\mathit{stride} \equiv 0 \pmod e$ and
  $e \mid |R|$;
* **(A2)** each observation's $\mathit{field} \bmod e$ is consistent with $\Lambda_e$;
* **(A3)** $e = \gcd\{\mathit{stride}\}$, unless a *proper divisor* is forced by (A2): stride 16
  with fields at $0/8/12$ means $e = 16$, not 4;
* **(A4)** $n = |R| / e$. A constant loop bound $B$ (`jge i, #B`) is a **cap**, not the length:
  `uint32_t a[16]` filled for `i < n` is still a 16-element array.

An array of structs is the case $e > \max$ field extent with $\Lambda_e$ non-trivial; per §2.5 it
must be emitted by wrapping an element type, never by `convert_to_array` on a built aggregate.

### 5.6 Constraint rules

```
[Direct]     o ∈ A_f, stride(o) = ⊥, κ(o) ∈ {R,W}
             ⊢ obs(R ∋ base(o)+field(o), sz(o), τ(v(o)))

[DerefAddrOf] Load/Store whose address operand is mop_a(frame location b)
             ⊢ obs(R ∋ b, sz, τ(v))              -- the access *is* at frame offset b

[DerefSlot]   Load/Store whose address operand is a stack slot / lvar holding an address
             ⊢ ¬obs(...)                          -- target unknown; the slot's value is a pointer,
                                                   -- which TRex already types as an ordinary SSA var

[AddrTaken]  mop_a(frame location b)  ⊢  seed(R = [b, b+w))  ∧  evidence(R, E2)

[Indexed]    o with stride s ≠ ⊥, index i
             ⊢ array-candidate(R ∋ base(o), e | s)
             ⊢ obs(Λ_e, field(o) mod e, sz(o), τ(v(o)))

[LoopBound]  Cbranch(¬(i < B)) with B constant  ⊢  count-cap(R, B)

[BulkCopy]   call memcpy/memmove/memset(dst = frame location b, size = n constant)
             ⊢  extent(R ⊇ [b, b+n))  ∧  evidence(R, E4)  ∧  suppress(π_body)

[LvarPrior]  lvar ℓ = (stkoff b, width w, type t, byref)
             ⊢  prior(R ⊇ [b, b+w))  ∧  elem-size-prior(t)  ∧  (byref ⇒ evidence(R, E2))

[Merge]      R₁, R₂ adjacent ∧ evidence(R₁ ∪ R₂) ≠ ∅            ⊢  merge(R₁, R₂)

[Split]      R ⊇ two disjoint address-taken bases b₁ ≠ b₂ with no observation spanning them
             ⊢  split(R, b₁, b₂)

[Suppress]   access with sz ≥ 16 that is part of a bulk copy, a frame fill, or a rep-movs
             ⊢  ¬obs(...)                                       -- WYSINWYX §4.8

[CalleeHint] call c with arg 0 a frame address b, callee parameter pointee type P
             ⊢  for each field (δ, s, τ) ∈ layout(P):  obs(R ∋ b, δ, s, τ)  ∧  evidence(R, E7)
             -- the only rule allowed to extend a region's length (§11.7)

[LibPrior]   call c with arg 0 a frame address b, class(this) = K ∈ Library, layout(K) = Λ_K
             ⊢  layout(R ∋ b) = Λ_K  ∧  evidence(R, E6)  ∧  confidence(R) = 0.85
             -- only when corroborated (§5.10); bypasses the inference DP entirely
```

`[Merge]` is the only rule that can join two lvars, and only with evidence: this is where TIE's
indistinguishability result and TRex's Fig. 1c are honoured.

### 5.7 Phases

| Phase | Input → output | Termination |
|---|---|---|
| P1 extract | microcode → $\mathcal{A}_f$, lvar table, frame geometry, call evidence | one pass |
| P2 regions | evidence → region set | monotone interval union; no iteration (frame offsets are absolute, so WYSINWYX's VSA↔ASI loop is unnecessary) |
| P3 fields | regions + observations → $\Lambda_R$ | squishy accumulation is monotone in the size map |
| P4 arrays | $\Lambda_R$ + strides → $(e,n,\Lambda_e)$ or reject | finite hypothesis test per region |
| P5 typing | observations → joined structural-type index per field | joins only; read-only w.r.t. inference |
| P6 emission | regions → aggregates/arrays in the serialized container + plan | — |
| P7 write-back | plan → IDA lvars | — |

### 5.8 Conflict resolution

Overlapping observations at one offset with different sizes are resolved in two steps: (i) squishy
splitting (L1) for *different starts*; (ii) for genuinely overlapping alternatives at the same
start, a **priority** decides, in the spirit of RecStruct's $10^5 / 10^3 / 10^1$:

| Observation class | Priority | Rationale |
|---|---|---|
| direct data access (E1) with a concrete size | highest | it is what the machine did |
| stride-bearing data access (E3) | high | ditto, plus element evidence |
| address-taken / call-argument address (E2, E4) | medium | says "one object", not "which fields" |
| lvar prior (E5) | lowest | measured to over-approximate |

A lower-priority candidate that overlaps a winning one is either dropped or turned into a union
alternative; it is never silently merged into a wider field.

### 5.9 Soundness, precision, impossibility

**Observable, no assumption.** For every observation: the absolute frame offset, the size, the
affine shape, and the structural type of the value.

**Assumed (opportunistic non-conservativeness), each flag-guarded.**

| Id | Assumption | Why it is reasonable | Flag |
|---|---|---|---|
| N1 | frame offsets are exact for $f$ | Hex-Rays already resolved SP deltas | — |
| N2 | an address-taken base implies one object | TIE's hint; `CVAR_BYREF` | `StackAggregateRequireEvidence` |
| N3 | a constant-size bulk copy implies one object of that size | `memcpy` semantics | `StackAggregateRequireEvidence` |
| N4 | stride ⇒ element size (modulo divisor ambiguity) | A1–A3 | `StackArrayRequireStrideEvidence` |
| N5 | lvar boundaries are hints, not truth | measured (§2.3) | `StackAggregateTrustLvarBounds` |
| N6 | bulk accesses are not field evidence | WYSINWYX §4.8 | `SuppressBulkCopyAccesses` |

**Coverage property.** For every region, every observation is covered by exactly one member or by
one union alternative, and unobserved bytes are padding. No member is invented that no observation
supports.

**Impossibility (intra-procedural).** There exist C programs with identical machine code and
different frame aggregate structure:

```c
struct { int a; int b; } s;  s.a = 1;  s.b = 2;   /* one 8-byte object, two fields */
int a; int b;                 a = 1;  b = 2;       /* two 4-byte objects              */

uint32_t a[2];                a[0] = 1; a[1] = 2;  /* array of 2                       */
struct { uint32_t f0, f1; } s; s.f0 = 1; s.f1 = 2; /* struct of 2 fields               */
```

Both pairs compile to the same stores at the same frame offsets. Hence **no** intra-procedural
analysis can decide merge-vs-split or array-vs-struct from direct accesses alone. Consequences
adopted by this design: (i) `[Merge]` requires evidence; (ii) array hypotheses require stride
evidence; (iii) every decision carries a confidence and an evidence list; (iv) the analysis is
opt-in per function and per region.

**Not claimed.** Source-level type identity, field names, array-vs-struct without stride evidence,
and object identity across functions (that is the inter-procedural pass's job).

### 5.10 Configuration

Proposed additions to `include/trex/inference_config.hpp` (parsed alongside the existing `-Z`
flags in `src/trex/inference_config.cpp`):

```
DisableStackAggregateAnalysis            = false
StackAggregateRequireEvidence            = true    // N2, N3
StackAggregateMergeAdjacentLvars         = false   // [Merge] across lvar boundaries
StackAggregateTrustLvarBounds            = false   // N5
DisableStackArrayDetection               = false
StackArrayRequireStrideEvidence          = true    // N4
StackArrayUseLoopBoundAsCap              = true    // A4
SuppressBulkCopyAccesses                 = true    // N6
StackRegionMinConfidence                 = 1
StackAggregateReportOnly                 = true    // no write-back until validated
```

### 5.11 Library priors: what is a fact and what is an inference

Everything above infers a layout from observations. A **library prior** does not: the layout of
`std::vector<T>` is a property of the implementation, not of the binary, and it can be *stated*. The
design question is therefore not "how do we infer it" but "what entitles us to assert it".

**The inference that is made.** Only one thing is inferred: that a particular frame object *is* an
instance of a known library class. The evidence is the callee of a call whose argument 0 is that
object's address, and the rule is `[LibPrior]`. Everything else — the member offsets, their sizes,
which of them are pointers — is read out of the library table.

**What entitles us to it.** The callee's mangled name determines the class of `this` exactly:

* `?<member>@?$<class>@<args>@std@@…` — the scope that follows the member name is the class;
* `??0<class>…` / `??1<class>…` — a constructor or destructor names its own class;
* anything else is rejected: function templates (`??$`), operator codes (`??R`), and MSVC's own
  helper classes, whose argument 0 is a guard or an eraser rather than the container.

The last case is not hypothetical. With a looser rule ("a known container appears somewhere in the
name") the measured corpus produced 34 aggregates, three of which typed MSVC's `_Tidy_guard`,
`_Simple_reallocation_guard` and `_Range_eraser` objects as containers; with the `this`-class rule
the count is 27 and every one matches ground truth (§11.9).

**Corroboration.** A prior is applied only when the object is consistent with it: the observed
extent and the decompiler's lvar width must not exceed the class's size, and every observed access
must fall wholly inside a member. A hint whose address matches no region is dropped rather than
attached to a containing region, because the containing region may be a different object.

**What is assumed, and what it costs.**

| Id | Assumption | Why it is reasonable | Cost if wrong |
|---|---|---|---|
| N7 | the binary was built with the toolchain whose layouts the table encodes | the table is checked against the PDB of the measured toolchain (MSVC 14.44 x64) | a wrong layout for every object of that class |
| N8 | argument 0 of a member function is `this` | MSVC x64 passes `this` in `rcx` | the prior is applied to the wrong object |
| N9 | the callee's name is trustworthy | symbols or signatures; the alternative is no prior at all | a false aggregate, reported with `kEvStlPrior` so it can be filtered |

**Impossibility, restated.** The intra-procedural impossibility of §5.9 does not apply to library
priors, and that is the point: `[Direct]` cannot distinguish a struct from two locals, but a call
to `std::vector<int>::size` can. The prior converts a *semantic* question into a *syntactic* one,
which is why it works where evidence does not exist at all — 0 of 123 stack objects in the `/Od`
STL probe have any field evidence (§11.10).

**Not claimed.** That the recovered layout is the source-level type: it is the layout of *one*
implementation, and a different toolchain version may place `_Mysize` or the SSO union elsewhere.

### 5.12 Evaluation metrics

* **Region level** — byte-range IoU against ground-truth local-variable extents (PDB/DWARF
  locals), plus the count of regions with no evidence (must be reported, never typed).
* **Field level** — precision/recall over `(offset, size)` sets per region (RecStruct Task 1).
* **Type level** — agreement of the rounded primitive with the ground-truth field type.
* **Array level** — element size exact match; count exact or within $\pm k$.
* **Safety** — number of merges performed without evidence (target: 0), number of bulk accesses
  that leaked into field inference (target: 0).

---

## 6. Design for this repository

### 6.1 Seams

| Seam | File | Change |
|---|---|---|
| frame side table | `src/frontends/ida/ida_lift.{hpp,cpp}` | new structs + recording at existing operand sites; **no IL change** |
| analysis | `src/analysis/stack_aggregates.{hpp,cpp}` (new) | IDA-free; consumes the side table + `StructuralTypes` |
| pipeline | `src/analysis/interproc.cpp` (tail of `run_trex_pipeline_interproc`, before `serialize_structural_types`) | run the pass; pass extra bindings |
| serialization | `src/trex/structural_serialize.{hpp,cpp}` | **optional** `extra_bindings` parameter, default empty ⇒ differential gate byte-identical |
| plan | `src/plugin/type_plan.{hpp,cpp}` | `TypePlan` gains `std::vector<PlannedStackRegion>` |
| write-back | `src/plugin/plugin.cpp`, `src/plugin/ida_types.cpp` | region-aware apply (existing path for single-lvar regions) |

### 6.2 Frontend side table

```cpp
enum class FrameAccessKind : uint8_t { DirectRead, DirectWrite, DerefRead, DerefWrite,
                                       AddressTaken, CallAddress };

struct FrameAccess {
  std::int64_t base_offset;              // absolute vd stack offset of the object base
  std::int64_t field_offset;             // extra constant displacement (usually 0)
  std::uint32_t size;                    // bytes touched
  FrameAccessKind kind;
  std::optional<std::int64_t> stride;    // constant multiplier of the index term
  std::optional<std::size_t> index_il_pc;// IL pc of the index value
  std::size_t il_pc;                     // instruction carrying the access
  std::uint8_t operand;                  // 0 = output, 1 = input0, 2 = input1
  int lvar_idx;                          // mba lvar index, or -1 for raw mop_S
  bool from_lvar_offset;                 // mop_l with ref.off != 0
};

struct FrameLvar { std::string name; std::int64_t stkoff; int width;
                   bool byref; bool is_arg; std::string type; };

struct FrameCall { std::string callee; std::optional<std::int64_t> dst_offset;
                   std::optional<std::int64_t> src_offset; std::optional<std::uint64_t> size; };

struct StackFrame {
  ea_t func_ea; std::size_t func_index;
  std::int64_t frsize, frregs, retsize, inargoff, minstkref, stacksize; int shadow_args;
  std::vector<FrameLvar> lvars;
  std::vector<FrameAccess> accesses;
  std::vector<FrameCall> calls;
};
```

`IdaLiftResult` gains `std::vector<StackFrame> frames;`.

Recording sites (all already visited by the lifter, all verified in §2.4):

* `lvar_location` — `mop_l` stack var: `base = stkoff + ref.off`, `size = sz`;
* `dest_varnode` — `mop_S`: `base = s->off`;
* `address_location` — Deref into stack space and `mop_a`: `AddressTaken` / `DerefRead` /
  `DerefWrite` with the **absolute** offset;
* `load_value(mop_a)` — **fix the NOSIZE case**: fall back to the outer `op.size` (or
  `ptr_size_`) before giving up, and record `AddressTaken` even when the IL keeps the fallback;
* `lift_subinstruction` (`mop_d`) — after emitting the address temp, walk its definition for
  `IntAdd` / `IntSub` / `IntMult` / `IntLeftShift` / `IntSext` to recover `stride` and `index`;
* `record_call_site` — `mop_a` argument ⇒ `CallAddress`; recognise `memcpy` / `memmove` / `memset`
  by the callee prototype (`void*` destination + `size_t` size) and record `FrameCall` with the
  constant size.

Two optional IL-level fixes, deliberately **not** in the first step because they change the golden
lift (`tests/e2e/golden/trex_lift_140001000.il`): emitting a real frame-address value for `mop_a`,
and handling `mop_sc` in operand position. The side table makes both unnecessary for the analysis.

### 6.3 Region builder (`src/analysis/stack_aggregates.cpp`)

1. Build a byte-interval map from `accesses`; exclude everything outside the local area using
   `inargoff`, `frregs`, `retsize`, `shadow_args`, `minstkref` (incoming arguments, saved
   registers, return address and the Windows x64 shadow space are not locals).
2. Seed regions: every byref lvar; every `AddressTaken` base; every lvar with an internal
   `ref.off`; every maximal cluster of accesses not covered by an lvar; every `FrameCall`
   destination with a constant size.
3. `[Merge]` adjacent seeds **only** with evidence (E2/E3/E4) and only when
   `StackAggregateMergeAdjacentLvars` is set; `[Split]` when two disjoint bases share a region and
   no observation spans them.
4. Accumulate `SquishySize`-equivalent field maps per region (reuse the rule, not the class — the
   class is bound to SSA variables).
5. Test array hypotheses (A1–A4) per region; prefer the lvar's element size as a tie-breaker only
   when stride evidence is absent and `StackArrayRequireStrideEvidence` is off.
6. Emit `StackAggregate { func_index, frame_offset, size, is_array, elem_size, elem_count, fields,
   evidence, confidence }`.

### 6.4 Typing and emission

* For each field, resolve the SSA variable from `(il_pc, operand)` and take
  `StructuralTypes::get_type_index(var)`; join the indices of all observations of that field
  (`mark_types_as_equal` / container join). Pointer fields keep their pointee's
  `colocated_struct_fields`, so nested aggregates come for free.
* Build the aggregate through `StructuralTypes::convert_to_struct(idx, member_sizes,
  has_unsized_array_at_end)` so the head/padding conventions match TRex exactly; emit sized arrays
  as `T[N]` spellings at the plan level (§2.5) rather than through `convert_to_array`.
* Bind regions to variables: extend `serialize_structural_types` with an optional
  `std::vector<std::tuple<ExternalVariable, std::size_t, Index>> extra_bindings` that bypasses SSA
  matching (stack rows otherwise resolve to nothing, §2.2) and takes precedence over a same-named
  extvar. Default-empty keeps the differential gate (`scripts/diff_oracle.py`) byte-identical.

### 6.5 Write-back

* **Single lvar covering the region** — existing path: `modify_user_lvar_info(func_ea, MLI_TYPE,
  info)` with `info.ll` from the recorded locator (`plugin.cpp:1076-1098`).
* **Multi-lvar region** — create one lvar over the region:

```cpp
lvar_saved_info_t info;
info.ll.location.set_stkoff(region.frame_offset);   // argloc_t::set_stkoff (typeinf.hpp:1250)
info.ll.defea = <first definition ea inside the region>;
info.type     = tif;                                 // struct / T[N]
info.size     = region.size;
info.flags   |= LVINF_SPLIT;                         // force a new variable at defea
modify_user_lvar_info(func_ea, MLI_TYPE | MLI_SET_FLAGS, info);
```

  and optionally fold the covered lvars into it through `lvar_uservec_t::lmaps`
  (`hexrays.hpp:1642-1653`, with `stkoff_delta` set by the caller). Guard with
  `lvar_t::accepts_type`, verify with `mba_t::get_stkvar`, and mark the function dirty.
* Creating lvars changes the decompiler's output and is not trivially undoable: ship it behind a
  separate action and behind `StackAggregateReportOnly`.

### 6.6 Verification plan

| Layer | Check |
|---|---|
| unit (IDA-free) | region/field/array builder over synthetic `StackFrame`s: evidence gating, squishy splitting, A1–A4, suppression, merge refusal |
| lift regression | `tests/e2e/test_lift.py` must stay **byte-identical** (side table only); re-record only if the optional `mop_a`/`mop_sc` IL fixes are adopted |
| differential gate | `scripts/diff_oracle.py` unaffected (no default-path change in `src/trex`) |
| e2e | new fixture with stack structs, arrays of structs, `memcpy`-initialised arrays, a union, and a negative control (two adjacent independent locals): assert the installed lvar types, the region geometry, and that no merge happened without evidence |
| write-back | decompile after apply; assert one lvar with the struct/array type, correct `stkoff`/width, no leftover overlapping lvars |
| bench | extend `tests/bench/dump_groundtruth.py` to emit local-variable types and frame offsets from the PDB; score with §5.11 |

---

## 7. Risks

| Risk | Mitigation |
|---|---|
| False merges of adjacent independent locals (TRex Fig. 1c; TIE) | `[Merge]` requires evidence; default off; confidence + evidence list in the report |
| Stack-slot reuse / lifetime overlap at one offset | conflicting field types ⇒ union alternative or drop, never a silent overwrite |
| Bulk initialisation (MSVC `0xCC` fill, `memcpy`, `rep movs`, 16-byte SSE copies) shatters a region | `[Suppress]` + WYSINWYX §4.8 thresholds; verify on the measured `memcpy` body |
| Several SSA variables per field (size is part of `Variable` identity) | join all observations of a field; never pick one |
| Hex-Rays lvar bounds over-approximate (§2.3) | treat as E5 prior only; regions may exceed lvar bounds; verify against `inargoff`/`minstkref` |
| `mop_a` semantics (`&v` modelled as `v`'s value) | side table carries the address; IL fix deferred and isolated |
| `Deref{addr=(stack,off)}` is ambiguous between "access at frame offset `off`" and "access at the address spilled in slot `off`" (§3.6) | only `mop_a`-derived derefs become frame observations; the side table records the operand kind |
| vd vs IDA stack offsets (`stkoff_vd2ida`, `lvar_uservec_t::stkoff_delta`) | pin the vd convention end-to-end; round-trip test in the e2e write-back check |
| Placeholder types (`int128_t` from a size-only type) look like results | mark size-only types explicitly in the report/TSV |
| Segment operands (`ss.2`) inside address expressions (measured) | the side table records the affine part; the segment term is ignored |

---

## 8. Roadmap

1. **MVP** — side table (direct + address-taken + deref-into-stack) → single-lvar regions → fields →
   `convert_to_struct` → existing apply path. Covers `n1`/`n2` in `fixture.c`. No IL change, no new
   lvars.
2. **Arrays** — stride extraction, A1–A4, `T[N]` emission; covers `loop_fill_const`,
   `struct_array_loop`, `memset_array`.
3. **Multi-lvar regions** — evidence-gated merge, `LVINF_SPLIT` lvar creation, `lmaps` folding;
   covers `ps[2]` (six lvars) and `memcpy_array`.
4. **Hardening** — unions from overlapping accesses, nested by-value aggregates, the optional
   `mop_a`/`mop_sc` IL fixes, bench scoring against PDB locals.

---

## 9. Verification log

Re-checked while writing this note (each item was read or measured again, not recalled):

| Claim | How verified |
|---|---|
| Stack rows of `main` are size-only placeholders | `ssa.cpp:570-585` (exact IL-variable match) + `structural_serialize.cpp:505-527` + `inference_config.hpp:56` (flag default `true`) + exported `.trex.vars.tsv` |
| Frontend emits no `Variable::stack_variable`; dummy `stack_pointer` | `grep` over `src/frontends/ida` (no hit); `ida_lift.cpp:1705-1709` |
| Co-location base rules (pointer-typed base, offset ≠ 0, both-non-constant skip) | `starts_at_analysis.cpp:141-236`, `:327-347` |
| Squishy rules, negative offsets, array-on-single-size | `aggregate_types.cpp:70-150`, `:218-260` |
| `Variable` equality includes size | `il.cpp:318-319` |
| `mop_a` NOSIZE fallback | operand probe: `mop_a(size=8) a-> mop_l(size=-1)`; `ida_lift.cpp:382-392` + `lvar_location` `sz <= 0` guard |
| Stack-space derefs exist and are the spilled-pointer shape | probe IL: 28 `Deref@1,sz=8{as=2,off=96/104}`, each preceded by a spill (`Copy stack[96] ← stack[1480]`); no `mop_a`-derived instance was observed |
| Stride / field offsets / loop bound in microcode | `MMAT_LVARS` dump of `sub_140001110` and `sub_140001000` |
| `memcpy` visible as a call with a typed prototype and constant size | lift summary of `sub_140001190` (`Src arg const void *`, `Size arg size_t`) + IL `CallWithFallthrough MCA(0x14000e380)` |
| lvar array types over-approximate extent | lvar dump of all five `/Od` functions (§2.3) |
| Sized arrays installable; printer never emits them | `type_plan.cpp:95`, `ida_types.cpp:217,225-233`, `c_types.hpp:162` with no caller, `c_type_printer.cpp:403,425,442` |
| `convert_to_array` refuses struct→array | `structural.cpp:1243-1251` |
| Apply path prefers the recorded locator | `plugin.cpp:1076-1098` |
| TIE's indistinguishability statement and `ptr({0:Tα,[e2]:Tβ})` | `tie.txt:1142-1163` |
| RecStruct priorities, budgets, LinkDref rule, stack-only ratios | `recstruct.txt:480-488`, `:584-595`, `:1727-1734`, `:1693-1696` |
| WYSINWYX memcpy/frame-fill suppression | `wysinwyx.txt` §4.8 |
| OSPREY hints and stack-inlined example | `osprey.txt:158-186` |
| ElWazeer structure/array declaration from pointer+constant | `elwazeer.txt:763-790` |

Not verified (excluded from the argument): ASPLOS '24 dynamic stack layout; Howard's stack coverage
(known only through the 2026 survey); DIVINE (abstract only).

SURE '25's variable definition is no longer unverified: the paper states verbatim *"we define the
notion of a variable to evaluate as uniquely identified by an offset within a function's stack
frame"*, uses DWARF locals as truth, and compiles its `-O2` binaries with `-fno-omit-frame-pointer`
(the MSVC analogue is `/Oy-`). Its split of functions into `Func_p` (primitives only) and `Func_c`
(composites) is the same split this note's benchmark needs, and its observation that decompilers
"break [composites] into their constituent elements" is the false-positive mode the scorer counts as
`fake_fields`.

---

## 10. References

1. J. Bosamiya, M. Woo, B. Parno. *TRex: Practical Type Reconstruction for Binary Code.* USENIX Security '25. https://www.usenix.org/system/files/usenixsecurity25-bosamiya.pdf
2. J. Lee, T. Avgerinos, D. Brumley. *TIE: Principled Reverse Engineering of Types in Binary Programs.* NDSS '11. https://users.ece.cmu.edu/~aavgerin/papers/tie-ndss-2011.pdf
3. G. Balakrishnan, T. Reps. *WYSINWYX: What You See Is Not What You eXecute.* ACM TOPLAS '07. https://research.cs.wisc.edu/wpis/papers/wysinwyx.final.pdf
4. G. Balakrishnan, T. Reps. *DIVINE: DIscovering Variables IN Executables.* SAS '07. https://link.springer.com/chapter/10.1007/978-3-540-69738-1_1
5. K. ElWazeer, K. Anand, A. Kotha, M. Smithson, R. Barua. *Scalable Variable and Data Type Detection in a Binary Rewriter.* PLDI '13. https://user.eng.umd.edu/~barua/pldi-2013.pdf
6. Y. Chen, Z. Fang, S. Wu, Y. Xu, Y. Wang, X. Yin, J. Wang. *RecStruct: Recovering Nested Struct Types from Stripped Binaries via Stack-Driven Unification.* USENIX Security '26. https://www.usenix.org/system/files/usenixsecurity26-chen-yuxin.pdf
7. Z. Zhang et al. *OSPREY: Recovery of Variable and Data Structure via Probabilistic Analysis for Stripped Binary.* IEEE S&P '21. https://zzhang.xyz/res/SP21a.pdf
8. A. Slowinska, T. Stancescu, H. Bos. *Howard: A Dynamic Excavator for Reverse Engineering Data Structures.* NDSS '11.
9. I. Haller, A. Slowinska, H. Bos. *MemPick: Data Structure Detection in Memory.* CCS '13.
10. *Practical Type Inference: High-Throughput Recovery of Real-World Structures and Function Signatures* (XTRIDE). CODASPY '26. https://arxiv.org/pdf/2603.08225
11. C. Zhu et al. *TYGR: Type Inference on Stripped Binaries using Graph Neural Networks.* USENIX Security '24. https://www.usenix.org/system/files/usenixsecurity24-zhu-chang.pdf
12. D. Xie et al. *ReSym: Harnessing LLMs to Recover Variable and Data Structure Symbols from Stripped Binaries.* CCS '24.
13. R. Arefin et al. *Type recovery in stripped binaries: a comprehensive survey of inference tools and methods.* Automated Software Engineering 33(128), 2026. https://link.springer.com/article/10.1007/s10515-026-00677-y
14. Hex-Rays SDK 9.5: `include/hexrays.hpp` (`lvar_t`, `lvar_saved_info_t`, `LVINF_SPLIT`, `lvar_uservec_t`, `mba_t` frame geometry), `include/typeinf.hpp` (`argloc_t::set_stkoff`).

---

## 11. Implementation (2026-12-12)

The pass described in §6 is implemented and wired end to end. This section records what was built,
what it measures, and what it still cannot do.

### 11.1 Files

| File | Role |
|---|---|
| `src/analysis/stack_frame.hpp` | IDA-free observation types (`FrameAccess`, `FrameLvar`, `FrameCall`, `StackFrame`) |
| `src/analysis/stack_aggregates.{hpp,cpp}` | region building, exact layout, hypothesis selection, type injection |
| `src/frontends/ida/ida_frame.{hpp,cpp}` | `FrameObserver`: walks one function's microcode and fills a `StackFrame`; attaches the emitted IL to the access it came from |
| `src/frontends/ida/ida_lift.cpp` | creates the observer per function, calls `prepare/observe/attach` around `lift_insn` |
| `src/analysis/interproc.{hpp,cpp}` | runs the pass after the aggregate phase, before serialization |
| `src/trex/structural_serialize.cpp` | optional `extra_bindings` so a frame slot can be bound to a type no SSA variable resolves to |
| `src/trex/structural.{hpp,cpp}`, `c_type_printer.cpp`, `type_rounding.cpp` | `StructuralType::array_element_count`: sized arrays (`T[N]`) survive join, rounding and printing |
| `src/plugin/plugin.cpp` | env flags, `.trex.stack.tsv` / `.trex.frame.tsv` / `.trex.stackdebug.tsv` reports |
| `tests/test_stack_aggregates.cpp`, `tests/test_stack_pipeline.cpp` | 19 IDA-free tests |
| `tests/bench/stack_score.py`, `stack_run.py`, `stack_diag.py` | corpus scoring, driving and diagnosis |

### 11.2 Layout: exact interval partition, not the greedy split

The admissible cut points are the observation boundaries that no unsuppressed observation straddles,
so every observation lies inside exactly one member and no observation is ever split. The cheapest
partition is a shortest path over the sorted cut points (`O(k^2)`), which is exact - the problem is
not NP-hard, unlike primitive rounding.

The cost model, and why each term exists:

| Term | Default | Why |
|---|---:|---|
| `member_cost` | 0.5 | Occam; small enough that fidelity wins over merging |
| `padding_byte_cost` | 0.25 | honest padding must be cheaper than an invented field |
| `uncovered_byte_cost` | 1.0 | asserting a typed field over bytes nothing touched is the expensive error |
| `size_mismatch_cost` | 1.0 | two 4-byte fields must not collapse into one 8-byte member |
| `type_conflict_cost` | 2.0 | a member that needs a union of conflicting types is a last resort |
| `array_penalty` | 1.5 | charged once for the array hypothesis |
| `blob_penalty` | 4.0 | "one opaque member" must never win a tie |

The greedy rule this replaces keeps the longer of two same-start observations and splits the
remainder, and `to_c_like_type` emits **every** remainder as a value member
(`src/trex/aggregate_types.cpp:139-147`). A 16-byte bulk fill plus two typed 4-byte stores therefore
becomes `val4, val4, val8` - an invented 8-byte field with an unconstrained type - where the exact
partition produces `val4, val4, pad8`. `StackAggregateOptions::greedy_layout` runs the faithful
port of the greedy rule so the two can be compared on the same corpus
(`TREXIDA_STACK_GREEDY_LAYOUT=1`).

### 11.3 Evidence, gating and the rules that are options

Implemented as specified in §5, with these concrete decisions:

* A region is emitted only with **two distinct field offsets, a recovered stride, or bulk evidence**.
  Address-taking and the decompiler's own lvar type raise confidence but never create an aggregate:
  an address-taken scalar is already typed by TRex as a pointer to the scalar.
* Merging two seeds requires an observation or a bulk copy that spans both. Evidence-free merging of
  adjacent locals is off by default (`TREXIDA_STACK_MERGE_LVARS=1`), and counted when it happens.
* A bulk range covering three or more lvars is treated as MSVC frame initialisation, not as object
  evidence, and is ignored for region creation and merging. Two lvars stay accepted because
  Hex-Rays often splits one array across two lvars.
* Two different lvars over the same bytes mark the region as **slot reuse**; without spanning, bulk
  or stride evidence the region is dropped rather than merged (TIE's stack-slot reuse, TIARA's
  known precision loss).
* Element size follows WYSINWYX `SI2ASI`: `max(stride, access length)`, with the layout marked
  approximate when an access is longer than the stride.
* Wide untyped accesses are suppressed only at **16 bytes and above** - the SSE width a compiler
  uses for a frame fill. At 8 bytes the rule ate real fields: a linked-list node's `next` pointer
  was suppressed, which cost three aggregates in the corpus.
* `zero_write_is_padding` (off by default) treats a field whose only evidence is a write of the
  constant zero, never read back, as padding. Compilers zero-fill the padding of an aggregate they
  store wholesale (`mov #0, a@4` between an `int` and a pointer); by access pattern alone that is
  indistinguishable from a real field, so it is an option that trades fake fields for lost fields.

### 11.4 What the observer can and cannot see

Recorded: direct reads and writes of stack slots (`mop_l` with an internal offset, raw `mop_S`),
address-taking (`mop_a`), frame addresses passed to calls, `memcpy`/`memmove`/`memset` with a
constant size, affine address expressions (`base + field + stride * index`, including the
`#const * xds(reg)` shape Hex-Rays emits), and the constant a comparison pins an index to.

Not visible: reads and writes through a pointer held in a register. When a function takes `&node`
and then dereferences it, the field accesses never appear as frame offsets. This is the main
residual gap and the reason `linked_nodes` style cases are scored as "not observable" rather than
"wrong".

### 11.5 Measured

* **Unit tests**: 79 pass (`trex_unit_tests`), 29 of them for this feature (24 in
  `test_stack_aggregates.cpp`, 5 randomized invariant cases in `test_stack_invariants.cpp`, 9 in
  `test_stl_prior.cpp`, 2 in `test_stack_pipeline.cpp` - the counts overlap by design, since the
  prior tests exercise the same layout table).
* **Lift regression**: `tests/e2e/test_lift.py` passes - `trex_lift_140001000.il` and its summary
  are byte-identical. The observer is a side table; no IL changed.
* **Differential gate**: `scripts/diff_oracle.py` reports every fixture byte-identical against the
  Rust oracle, including the new `array_element_count` field and the `extra_bindings` parameter
  (default `nullptr`).
* **Fixture**: a loop-filled `uint32_t a[8]` is recovered as `int32_t[8]`; before the pass the same
  lvar was `int128_t`, then `padding[40][8]`, then `void[8]`.
* **Corpus** (`tests/bench/stackagg`: 26 binaries, PDB ground truth, case functions only, scored by
  `tests/bench/stack_run.py`). 51 ground-truth aggregates; 28 of them have any evidence the pass can
  use (two field offsets, a stride or a bulk copy); the rest are structs that are zero-initialised
  and then only passed by address, which no intra-procedural method can recover.

  | variant | matched | of observable | fake fields | elem exact | count exact | emitted size exact | false positives |
  |---|---:|---:|---:|---:|---:|---:|---:|
  | exact partition (default) | 20 | 20 / 28 | 10 | 4 | 5 | **11** | 6 |
  | greedy split rule | 20 | 20 / 28 | 10 | 4 | 5 | 9 | 6 |
  | exact + `zero_write_is_padding` | 16 | 16 / 28 | 7 | 4 | 5 | 10 | 6 |

  The two layouts agree on which regions are aggregates and on every field they both emit; they
  differ in the *tail*. The greedy rule stops at the last observed entry, so the type it produces is
  smaller than the object (`case_bulk_copy`: 17 bytes against a 24-byte ground truth), while the
  exact partition emits the trailing padding and matches the size. That is the whole measured
  advantage on this corpus: 11 against 9 emitted sizes.

  `zero_write_is_padding` removes 3 fake fields and costs 4 aggregates, so it stays off by default.

* **Case-level detail** worth keeping: `bulk_copy_init_od` and `linked_nodes_od` reach field
  precision and recall 1.00; `array_of_structs_od` recovers element size and count exactly;
  `negative_controls_od` keeps two adjacent arrays apart and matches 3 of 4 regions.
* **The STL cases are scored but unrecovered.** The ground truth now flattens MSVC's wrapper
  aggregates (`std::vector<int>` → `(0,8),(8,8),(16,8)`, `std::basic_string` → `(0,16),(16,8),(24,8)`,
  `std::map<int,int>` → `(0,8),(8,8)`), so the seven STL aggregates are part of the 51 and are all
  *unobservable*: the owning function only takes their address and hands it to out-of-line helpers,
  so no field of the object is ever accessed inside the function. The pass therefore takes the
  layout from the callee's recovered parameter pointee (§11.7); on this corpus TRex has no pointee
  type for those helper parameters, so the STL score stays at zero for a reason that is a
  *helper-parameter typing* gap, not a stack-analysis gap.

### 11.6 Known gaps

1. **Multi-lvar regions are report-only.** An array Hex-Rays split across two lvars
   (`struct S a[4]` over lvars 2 and 3) is recovered but not bound to a variable, because binding
   it needs a new lvar (`LVINF_SPLIT` plus `lvar_uservec_t::lmaps`) and that changes the
   decompiler's own variable layout.
2. **Packed and mixed-padding structs without field accesses** produce nothing: a struct that is
   zero-initialised with `memset` and then only passed by address has no field evidence at all.
   The scorer separates these from real misses through the frame-evidence report.
3. **Zero-filled padding** is ambiguous; see `zero_write_is_padding`.
4. **Reads through a register-held pointer** are invisible (§11.4).
5. **STL wrappers are unrecovered** for the reason in §11.7: the layout exists in the callee's
   parameter pointee, and TRex does not type those parameters on this corpus.

### 11.7 Callee-layout hints

A stack object that is only ever handed to helpers (every MSVC STL wrapper in the corpus) has no
field access inside its own function. TIE's pointer hint is the published answer: the layout comes
from the *pointee* of the pointer that was passed. The pass implements it as follows.

* The frame observer records, for every call, which arguments are frame addresses and at which
  argument index (`FrameCall::frame_args`), plus the callee's machine address. This is a superset
  of `CallSite::arg_pointees`, which only covers the literal `&local` spelling and measured empty on
  the STL corpus because the address is materialised before the call.
* `run_trex_pipeline_interproc` maps `(caller, callee_ea)` to a call site and the callee's
  `FunctionInterface`, resolves the parameter's SSA type, follows `StructuralType::pointer_to`, and
  emits a `CalleeHint { caller_func, base_offset, pointee_type }`. When the callee parameter has no
  type, the caller's own argument variable is tried - but only when the `(caller, callee)` pair has
  exactly one call site, because a `FrameCall` carries the callee address and not the call site's IL
  address, so several calls to one callee cannot be told apart.
* A hint contributes one observation per recovered pointee field (offset and `observed_size()`,
  type index attached), with `kEvCallAddress` as its evidence. Hint-derived observations are the
  only ones allowed to grow a region's length.

Measured: `stl_vector_string_od` takes 3 regions and 7 fields from callee pointees,
`stl_map_shared_od` 5 and 12; `stl_optional_variant_od` gets none. The STL score stays at zero
because the *helper parameters themselves* have no recovered type (the inter-procedural log reports
299 values without a type on that binary). The mechanism is evidence-based and stays on by default;
the blocker is upstream of it.

### 11.8 Correctness review (2026-12-13)

Two defects were found by re-reading the pass against the corpus and fixed:

* **A `memcpy(dst, src, n)` observation was placed at `dst_offset` in *both* regions.** In the
  source region that offset lies outside the region, and the hint-driven length extension then grew
  the source object from 24 to 48 bytes (`bulk_copy_init_od` lost one exact emitted size). The
  observation is now placed at whichever of `dst_offset`/`src_offset` lies inside the region, and
  only hint-derived observations may extend a region. Regression test:
  `stack_bulk_copy_does_not_stretch_the_source_region`.
* **The caller-side hint fallback could read another call site's arguments** when a caller calls
  one callee more than once. It is now restricted to unambiguous `(caller, callee)` pairs.

The ground-truth extractor was also corrected: `validate.py` compares the *declared* layout
(`fields_declared`) while scoring uses the flattened one, and a union is reported opaque for
scoring with its members kept for validation - `drop_contained` had collapsed a union's overlapping
members to the widest one. `tests/bench/stackagg/validate.py` now reports 0 failures over 19
checked layouts.

A second pass (same day) added randomized invariant tests and found four more defects:

* **Two aggregates could describe the same stack bytes.** Two regions that overlap without spanning
  evidence were both kept, and an emitted size can exceed its region (an extrapolated array count, a
  library prior), so even disjoint regions could produce overlapping types. Both cases are now
  resolved - the better-evidenced one wins, ties keep the lower base - at the region level and again
  after emission. Found by `tests/test_stack_invariants.cpp`, which generates random frames and
  checks that members tile their object, that arrays cover theirs, and that no two aggregates of one
  function overlap unless one is flagged as slot reuse.
* **The frame observer attached the wrong value variable.** It took the *first* store/load of the
  emitted block, but an address expression that contains a nested instruction lifts that instruction
  first, so a `ldx` whose address involves a load typed the field with the nested load's result. It
  now takes the last.
* **`confidence_of` ignored its `members` argument**: a layout that is mostly padding reported the
  same confidence as one that is fully observed. It now subtracts a term proportional to the padding
  fraction (confidence is advisory unless `min_confidence` is set).
* **Two shadowed `offset` variables and one dead parameter** in `src/analysis/interproc.cpp`, found
  by compiling the analysis sources with `/W4`; the project sources are now warning-clean at `/W4`
  (the only remaining warnings come from the IDA SDK headers).

A third pass compiled the *whole* project with `/W4` (core, reference frontend, analysis, tests)
and fixed what it found outside this feature: an uninitialized `success` in
`CTypes::update_structural` (every reachable path assigns it, but an unhandled `BuiltIn` variant
would have returned garbage), a loop variable shadowing a parameter in `StructuralType::join`, a
shadowed `sz` in the serializer, a shadowed `sp` in the Ghidra-text lifter, an unused
`last_colocated_is_self` whose condition was recomputed inline, and a `fopen` deprecation that is
now silenced project-wide (`fopen_s` does not exist on the other platforms this builds for). The
scripts were linted too: an invalid escape sequence in a `diff_oracle.py` docstring and three
unused imports. `/w14061` reports unhandled enumerators in five core files; those are deliberate
subset switches in ported code - `constant_folding` folds only some operators, and the clean `/W4`
build shows none of them leaves a variable uninitialized.

### 11.9 Standard-library priors

**The measurement that forces this.** `tests/bench/stl_probe.py` compiles 40 STL usages (one
function per container/operation) and reports, per stack object, how much evidence the pass could
find in the owning function. At `/Od`: **123 stack lvars, 0 with intra-procedural field evidence**
(two distinct field offsets or a stride). Every STL wrapper is only address-taken and handed to an
out-of-line helper, so no access pattern exists to infer from. This is not a gap in the layout
algorithm; it is the reason no evidence-driven system can recover these objects.

**What the literature does instead.** No published system reconstructs an STL container's *member
layout* from binary evidence. TIARA (CGO '22) and STILL (EMNLP '26) predict container *identity*;
DIRTY (USENIX Sec '22) and XTRIDE (CODASPY '26) copy a real type out of a vocabulary mined from
DWARF; TypeForge (S&P '25) and OSPREY (S&P '21) have no library prior and skip variables with no
access pattern. The practical technique is Rolf Rolles': create the instantiated container types
*programmatically* from the known MSVC layouts (`parse_decls` + format strings,
`STLTypes-ForDistribution.py`), which his February 2022 note shows applied to a whole IDB with no
manual work.

**What is implemented here.** `src/analysis/stl_prior.{hpp,cpp}` holds the MSVC x64 layouts
(`vector` 24, `basic_string` 32, `map`/`set`/`list` 16, `deque` 40, `shared_ptr` 16, `unique_ptr` 8,
`unordered_map` 64) and a mangled-name recogniser; `interproc.cpp` turns a call whose argument 0 is
a frame address into an `StlHint`; `build_stack_aggregates` applies the layout directly, bypassing
the inference DP, when the object is consistent with it.

The recogniser's rule is *the class of `this`*, not "a container appears in the name":

* `?<member>@?$<container>@<args>@std@@...` - the scope after the member name is the class;
* `??0<container>...` / `??1<container>...` - a constructor or destructor names its class;
* everything else is rejected: function templates (`??$`), operators (`??R`), and MSVC's own helper
  classes (`_Tidy_guard<std::vector<...>>`, `_Simple_reallocation_guard`, `_Range_eraser`, lambdas
  inside `basic_string::append`), whose argument 0 is a guard or an eraser, not the container.

A *member* template is rejected with them, and that is a coverage limit rather than a safety rule:
`std::vector::emplace_back` mangles as `??$emplace_back@H@?$vector@H@std@@...`, so an object that is
only ever handed to `emplace_back` gets no prior. Accepting it would mean skipping the member
template's own argument list to find the class token, and a mis-parse would type a non-container as
a container - the exact failure the `this`-class rule removed. `push_back`, the constructors, the
destructors and every non-template accessor are recognised.

That rule is what the measurement demanded. With the earlier "container appears anywhere" version,
34 aggregates were emitted and three of them typed MSVC's `_Guard`/`_Eraser` objects as containers
(field precision 0.92). With the `this`-class rule:

| | before | after |
|---|---:|---:|
| prior aggregates | 34 | 27 |
| matched to a ground-truth object | 32 | 27 |
| objects with no ground truth | 2 | 0 |
| field precision / recall | 0.92 / 0.99 | **1.00 / 1.00** |

**Limits.** The prior needs the callee's *name*, so it needs symbols (the benchmark gives the
analysis function names only - no types, no locals). Element-dependent layouts (`optional`,
`variant`, `pair`, `tuple`, `array`, `function`) are not in the table. 25 of 52 hints reach no
region: the hinted address is an interior pointer (`&v._Mylast`) rather than the object's base, and
matching a hint to a *containing* region is deliberately not done, because the region could be a
different object.

### 11.10 The STL benchmark

Two pieces, both new:

* `tests/bench/stl_probe.py` - the observability matrix. 40 cases (vector/string/map/unordered_map/
  list/deque/shared_ptr/optional/variant/pair/tuple/array/function plus a plain-struct control),
  built at `/Od`, `/Od /Ob2`, `/O1`, `/O2` and `/O2 /Ob3`; PDB ground truth per binary; the analysis
  run receives **function names only**; the report is per object: evidence found, prior applied,
  predicted versus ground-truth fields.
* `tests/bench/stack_run.py --names` - the existing 26-binary corpus scored with symbols, so its
  STL cases become recoverable instead of unobservable.

Both use `TREXIDA_NAMES_FROM`, which applies the ground truth's function names to the analysis
database and nothing else.

**Measured matrix** (case functions only; "evidence" = two distinct field offsets or a stride in
the owning function):

| variant | stack lvars | with evidence | prior-backed | case predictions | field P / R |
|---|---:|---:|---:|---:|---|
| `/Od` | 123 | 0 | 27 | 36 | 0.80 / 1.00 |
| `/Od /Ob2` | 102 | 25 | 24 | 50 | 0.96 / 0.90 |
| `/O1` | 47 | 22 | 2 | 20 | 0.54 / 0.25 |
| `/O2`, `/O2 /Ob3` | 20 | 0 | 0 | 0 | - |

The benchmark question has an answer: **`/Od /Ob2` is the configuration in which STL wrappers are
satisfiable.** Inlining at debug optimisation puts the accessors' field reads back into the owning
function (25 objects with evidence, 8 of them recovered without any prior) while the object still
lives in the frame. `/Od` keeps the objects but inlines nothing, so only the prior can recover them
(27 objects, exactly). `/O1` inlines and starts promoting, and `/O2` inlines everything: the
constructors and destructors disappear, so there is no call left to carry a prior, and the object is
only zero-initialised - 20 stack lvars remain in the whole binary, none of them recoverable by any
intra-procedural method.

**Corpus, scored with and without symbols** (`tests/bench/stack_run.py`, 26 binaries, case
functions, IoU >= 0.5):

| | GT | observable | matched | fake fields | elem | count | size exact | false positives |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| no symbols | 51 | 28 | 20 | 10 | 4 | 5 | 11 | 6 |
| with symbols | 51 | 28 | **26** | 10 | 4 | 5 | **15** | 6 |

The six extra matches are the corpus' STL cases (`stl_vector_string_od`, `stl_map_shared_od`,
`stl_optional_variant_od`), all at field precision and recall 1.00, with no new false positives.

Two defects were found by running the corpus with symbols and are fixed:

* A `memcpy` between two frame addresses was dropped when the decompiler had split the destination
  into three lvars, because the frame-fill guard treated "covers three lvars" as an initialisation.
  The guard now applies to fills only; a copy is the evidence that the lvars are one object
  (`bulk_copy_init_od` went back to 2 matched / 2 exact sizes).

### 11.11 What a function name buys

The benchmark above is also an experiment in what symbols are worth, because the same binaries were
scored twice, once with names and once without. Three channels, all measured:

| channel | without names | with names |
|---|---:|---:|
| library prior (`[LibPrior]`, needs the callee's name) | 0 objects | **27 objects, field P/R 1.00** |
| decompiler typing of calls → callee-pointee hints and field-value types | `stl_optional_variant_od` 0 matched | **2 matched, P/R 1.00** (not prior-backed) |
| " | `plain_array_fills_od` elem 1 / count 1 / size 2 | elem 2 / count 2 / size 3 |
| corpus total | 20 matched, 11 exact sizes | **26 matched, 15 exact sizes**, no new false positives |

The second channel is the one that is easy to miss: a *named* callee lets the decompiler apply a
prototype, so the argument gets a type, and a typed argument feeds both the callee-pointee hint and
the field-value types. An unnamed `sub_140001234` leaves it untyped - the run log's "8018 value(s)
without a type" on the probe binary is exactly this.

The third channel is rendering rather than inference: once a struct type is applied, Hex-Rays names
a local after the member it is assigned from (`this->_IPcount` → `IPcount`, `v30._Myres` →
`Myres`), so applying a known layout also recovers names. **[inference, from the exact
name correspondence in the published screenshot; not verified here]**

**The limit.** Names do not create access evidence. At `/O2` *with* names the pass recovers nothing:
the constructors and destructors are inlined, so no call survives to carry a prior, and the object
is only zero-initialised. A name helps when a call survives; when nothing survives, neither route
works.

### 11.12 Generating the library table instead of writing it

The layout table in `stl_prior.cpp` is nine hand-written containers, cross-checked against the PDB
of MSVC 14.44 x64. The same idea covers every library class whose headers are available - and for
MSVC they are (Rolf Rolles' `MSVC-CRT.md` indexes every CRT version's headers; the STL itself is
open source). A generator would compile a small program against the *matching* headers and print
`sizeof`/`offsetof` for a list of classes (`basic_streambuf`, `basic_filebuf`, `codecvt`,
`_Tree_node`, the locale facets), producing the table mechanically and removing the version risk
that N7 carries. This is the one piece of the design that is specified but not implemented.
