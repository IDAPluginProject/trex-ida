# research/

Research notes on the two places where this repository goes beyond porting TRex: **type rounding** —
the phase that turns a recovered *structural type* (the behaviours a binary was observed to exhibit
for a variable) into a **union of C primitive types** — and **stack-local aggregate reconstruction**,
the phase that recovers the structs and arrays a function keeps in its own stack frame.

| File | Contents |
|---|---|
| [`type-rounding-algorithms.md`](type-rounding-algorithms.md) | The main note: the problem as implemented here, five concrete weaknesses of the current algorithm, a survey of the relevant literature (every citation fetched and checked), a specified replacement algorithm, and measurements from a prototype. |
| [`prototype/`](prototype/) | The prototypes that produced the measurements: `rounding_bench.cpp` runs this repository's own `trex::round_up` unmodified next to an exact minimum-cover solver over the same capability model; `rounding_bb.cpp` adds the branch-and-bound search of note §4.4b and its verification modes. See [`prototype/README.md`](prototype/README.md) to build and run them; [`prototype/results.txt`](prototype/results.txt) and [`prototype/results_bb.txt`](prototype/results_bb.txt) are the captured outputs. |
| [`stack-local-aggregates.md`](stack-local-aggregates.md) | Stack-local struct/array recovery: measured baseline, the signal that survives in `MMAT_LVARS` microcode, a TRex-style formalization (observations → constraint rules → phases → soundness and impossibility → configuration flags), an implementation plan (seams, data structures, write-back, verification), a log of what was re-checked, and §11: the implemented pass with its cost model, measured corpus results (exact partition vs the greedy split rule), the standard-library prior, the STL benchmark and known gaps. |
| [`paper/stack-local-aggregates.typ`](paper/stack-local-aggregates.typ) | The conference-style paper: method, related work, formalisation, implementation, evaluation and ablations, with diagrams. Compile with `typst compile research/paper/stack-local-aggregates.typ`. |
| [`paper/proofs/StackAggregates.lean`](paper/proofs/StackAggregates.lean) | The mechanised claims: no trace-only analysis can recover the object decomposition, the greedy same-start rule invents an unsupported value member, and every library prior tiles its object. Checked with `lean` 4.36. |

## Headline findings

1. **The current algorithm does not compute what the paper defines.** TRex §3.3.5 defines type
   rounding as finding *the smallest subset* of primitives forming a supertype of the input;
   the implementation's elimination greedy returns an *inclusion-minimal* cover, which is not
   always minimum-cardinality. Measured: 6.25 % of sampled types get a strictly larger union
   than necessary, and the overall primitive count is 3.1 % above the optimum.
2. **The cost is dominated by the data structure, not the search.** `CapabilityVec` keeps
   capabilities in `std::map`s and copies them per primitive per type: ≈ 1.4 ms per type
   measured. A bit-parallel re-implementation of the *same* algorithm over flat arrays is
   29 µs per type and reproduces the upstream output exactly.
3. **Exact is also fast, because the primitive set is fixed.** Precomputing all `C(n, k)`
   subsets of the primitive set once per binary, plus a per-capability bitmap of the candidates
   covering it, makes an *exact* minimum-cover query cost 2.0 µs per type (0.27 µs memoised),
   and the precision objective 21 µs — 68× faster than the current implementation while
   returning a provably optimal union.
4. **A GPU is a wrong device for this.** The instances are tiny (~5 words wide) and there are
   millions of them; the parallelism to exploit is across types, and the transferable idea from
   the GPU covering-problem literature is the word-parallel layout, not the algorithm.
5. **The objective is stated explicitly, and the weights are part of it.** The note defines the
   precision objective (minimise over-coverage, tie-break on fewer primitives) and shows it is
   computable with the *same* precomputed tables, because `over-coverage(T,S) = |U(S)| − |T|`:
   the objective is a property of the cover alone. Measured on the synthetic corpus, the count
   optimum and the precision optimum differ on 0.15 % of types and by 0.02 over-covered
   capabilities. With uniform weights, though, both exact objectives emit a `VoidPtr` for 9.4 %
   of non-pointer types, which `apply_to_structural_type` rejects; §4.6a gives the required
   per-capability weight table (pointer dominant, then float/code categories).
6. **Branch and bound beats the precomputed table** (§4.4b, verified 2026-11-13): element-based
   branching with forced propagation is exact in 4.4 µs/type against the table's 10.3 µs/type,
   needs no 0.5 MiB table, and has no `K_max` cap. A whole-universe target needs 18 primitives
   and is simply missed at `K_max = 4`.
7. **The dominance reduction is a trap.** Dropping primitives whose capabilities are contained in
   another's preserves the minimum *count* but not the *tightest* cover: solving the same
   objective over the reduced set (18 primitives) gives 3.9 more over-covered capabilities per
   type than over the full set (25). The precision objective must use the full primitive set.

## Stack-local aggregates — headline findings

1. **The information is in the microcode, not in the IL.** `MMAT_LVARS` still carries the object
   base, the field offset (folded into the lvar reference), the stride (the constant multiplier),
   the index variable, the access size and the loop bound. The lifter loses base *and* field
   offset because `mop_a` wraps a `mop_l` whose `size == -1`, which falls back to
   `UnderspecifiedOutputModification`; the co-location analysis then has no pointer-typed base.
2. **Every stack row of `fixture.exe`'s `main` is a size-only placeholder** (`int128_t`,
   `uint64_t`, `int32_t`): a row's `varnode(stack, off, width)` matches no instruction exactly, so
   `serialize_structural_types` emits a type whose only content is its size.
3. **Arrays are recoverable, including arrays of structs** (stride 16 with fields at 0/8/12), and
   sized arrays already install — `T[N]` is parsed by the plan and the installer; only the printer
   never emits it. `memcpy`/`memset` give extent and object identity but no element boundaries, and
   their bodies must be suppressed or a 32-byte array shatters into fake 16-byte fields.
4. **Hex-Rays's own lvar types are a prior, not a fact**: `uint32_t a[8]` becomes `_DWORD[10]`,
   `struct S a[4]` becomes a 56-byte `_DWORD[14]` plus a stray 4-byte lvar.
5. **`Deref{addr=(stack,off)}` is ambiguous** between "access at frame offset `off`" and "access at
   the address spilled in slot `off`"; only the measured kind (the second) occurs in practice.
6. **The problem is undecidable intra-procedurally** — struct-vs-array and merge-vs-split have
   identical machine code — so the design merges only on evidence, requires stride evidence for
   arrays, and exposes every assumption as a flag.

## Corrections to the earlier chat in this repository

The previous conversation cited several sources without checking them. Verified corrections are
in §3.5–3.6 of the main note; the short version:

* `https://arxiv.org/html/2608.24955v1` is a decompilation **survey**, not CuLifter. CuLifter is
  <https://arxiv.org/abs/2604.27486>.
* RecStruct's "TRex does not model nesting" is contradicted by TRex §3.1/§3.3.6 and by
  RecStruct's own table (TRex: 89–93 % nesting precision, ≤ 0.94 % recall — the gap is recall).
* The classical `H_n` guarantee is for the *add*-greedy; TRex uses an *elimination* greedy, so it
  does not transfer — and Feige (1998) shows no polynomial algorithm beats `ln n` by more than
  `O(log log n)` anyway. Approximating better is a dead end; solving exactly is not.
