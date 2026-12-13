// Conference-style paper for the stack-local aggregate work in this repository.
//
//   typst compile research/paper/stack-local-aggregates.typ
//
// Every number in this paper is measured on the tree this file lives in; the scripts that produce
// them are tests/bench/stack_run.py (corpus), tests/bench/stl_probe.py (STL observability matrix),
// tests/e2e/test_lift.py (lift golden) and scripts/diff_oracle.py (differential gate).

#set document(
  title: "Stack-Local Aggregate Reconstruction with Library Priors",
  author: "trexida",
)

#set page(paper: "us-letter", margin: (x: 0.75in, y: 0.85in), numbering: "1")
#set text(size: 10pt, lang: "en")
#set par(justify: true, leading: 0.55em)
#set heading(numbering: "1.")
#set math.equation(numbering: "(1)")
#show heading.where(level: 1): it => block(above: 1.4em, below: 0.7em)[
  #set text(size: 11pt, weight: "bold")
  #it
]
#show heading.where(level: 2): it => block(above: 1.1em, below: 0.5em)[
  #set text(size: 10pt, weight: "bold")
  #it
]
#show raw: set text(font: "DejaVu Sans Mono", size: 8pt)
#show link: set text(fill: rgb("#1a4f8a"))

// ---------------------------------------------------------------------------------------------
// Diagram helpers. Native primitives only, so the paper compiles without downloading a package.
// ---------------------------------------------------------------------------------------------
#let ink = luma(30%)
#let tone = luma(238)
#let tone2 = luma(214)
#let tone3 = luma(186)

#let cell(w, h, fill, label, size: 6pt) = rect(
  width: w, height: h, fill: fill, stroke: 0.4pt + luma(80%), inset: 0pt,
  align(center + horizon, text(size: size, label)),
)

#let hrow(cells) = stack(dir: ltr, spacing: 0pt, ..cells)

#let node(body, w: 100%, fill: tone) = rect(
  width: w, inset: (x: 5pt, y: 3.5pt), radius: 2.5pt, fill: fill,
  stroke: 0.5pt + luma(60%), align(center, text(size: 7.5pt, body)),
)

#let down = align(center, text(size: 9pt, sym.arrow.b))

/// One group of the evidence chart: two bars, bottom-aligned, with the variant's name.
#let bars(variant, ev, pr) = block(
  height: 56pt,
  align(bottom + center,
    stack(dir: ttb, spacing: 2pt,
      hrow((
        rect(width: 13pt, height: ev * 1.4pt, fill: tone3, stroke: 0.4pt + luma(80%)),
        rect(width: 13pt, height: pr * 1.4pt, fill: tone2, stroke: 0.4pt + luma(80%)),
      )),
      text(size: 6pt, variant),
      text(size: 5.5pt, [#ev / #pr]),
    )),
)

#align(center)[
  #block(text(size: 16pt, weight: "bold")[
    Stack-Local Aggregate Reconstruction with Library Priors:\
    Recovering C++ Standard-Library Objects in a Function's Own Frame
  ])
  #v(0.4em)
  #block(text(size: 10pt)[trexida project])
  #v(0.2em)
  #block(text(size: 8.5pt, style: "italic")[
    Artifact: `research/stack-local-aggregates.md`, `tests/bench/stack_run.py`,
    `tests/bench/stl_probe.py`
  ])
]

#v(0.8em)

#block(width: 100%)[
  #set text(size: 9pt)
  *Abstract.* A decompiler types a function's stack slots badly: at best it names an object, at
  worst it invents a scalar for a struct. Existing structural type recovery reconstructs what a
  *pointer* points at, but a function's own frame is invisible to it, because frame accesses are
  plain stores to fixed offsets with no pointer to follow. We reconstruct stack-local aggregates
  from Hex-Rays microcode with a side-table frame observer that changes no emitted IL, and we
  choose the field layout by *exact interval partition* rather than by a greedy split, which is what
  lets a type cover the whole observed object. On a 26-binary corpus with PDB ground truth the pass
  recovers 20 of 28 objects that have any intra-procedural evidence, with no evidence-free merges and
  no bulk-copy leakage. The harder result is negative and then positive: for C++ standard-library
  wrappers there is *no* evidence at all --- 0 of 123 stack objects in a 40-case STL probe have a
  single field access in the owning function --- so we add a library prior keyed on the class of
  `this` in the callee's mangled name. That recovers 27 of 27 objects at field precision and recall
  1.00, and a loose version of the same rule mis-typed three of MSVC's own guard objects as
  containers. We also report the first measurement of what symbols are worth here: the same corpus
  scored with and without function names goes from 20 to 26 recovered objects and from 11 to 15
  exact emitted sizes, with no new false positives.
]

#v(0.6em)

#columns(2, gutter: 0.28in)[

= Introduction

A function's frame is where a decompiler is weakest. Hex-Rays will name a local and guess a type,
but the guess is driven by how the slot was touched, not by what the source said, so a struct
becomes `__int128`, an array becomes `padding[40][8]`, and an object that is only handed to a helper
becomes an opaque blob. Structural type recovery systems --- TRex @bosamiya2025trex, TIE
@lee2011tie, OSPREY @zhang2021osprey --- do not help, because they follow *pointers*: a frame access
is a store to a fixed offset with no pointer to follow, and the co-location rule that makes
structural typing work has nothing to key on.

This paper reconstructs the aggregates a function keeps in its own frame, and it is deliberately
honest about the two places where that is impossible.

*Contributions.*

1. *A frame observer that changes no IL.* Observations are collected from Hex-Rays microcode at
   `MMAT_LVARS` into a side table, so the lifted IL --- and therefore the golden test and the
   differential gate against the Rust reference --- stays byte-identical.
2. *Field layout as an exact interval partition.* Admissible cuts are observation boundaries; the
   cheapest partition is a shortest path over them. The greedy split rule of the reference
   implementation emits the split remainder of a wide access as a *value* member, which is a fake
   field; the partition emits padding and covers the object. Measured: 11 versus 9 exact emitted
   sizes on the corpus, everything else equal.
3. *A measurement of the standard-library wall.* For 40 STL usages across five optimisation
   configurations we report how much evidence exists in the owning function. The answer is none at
   `/Od` (0 of 123 objects) and `/O2` (0 of 20), and only `/Od /Ob2` --- inlining without promotion
   --- makes the objects observable.
4. *A library prior with a soundness rule.* The prior is applied only when the *class of `this`* in
   the callee's mangled name is a known library class, and only when the object is consistent with
   that class. A looser rule --- "a container appears somewhere in the name" --- mis-typed MSVC's
   `_Tidy_guard`, `_Simple_reallocation_guard` and `_Range_eraser` objects as containers.
5. *A measurement of what symbols buy.* The same corpus, scored with and without function names.

= Problem statement

We consider one function $f$, its frame, and the microcode the decompiler produces for it. The
frame is a set of byte offsets; an *object* is a contiguous range that the source declared as one
aggregate (a struct, an array, a library wrapper). We are given no symbols except optionally
function names, and no type information at all.

*Observable.* For every microcode operand that resolves to a frame location: the absolute offset,
the access size, the affine shape of the address, and the SSA variable carrying the value. For
every call: which arguments are frame addresses, at which argument index, and the callee.

*Not decidable.* Type *recovery* assumes a ground truth: for a source program $S$ compiled to
$[S]$, a perfect recovery tool $zeta$ would satisfy $forall S, v: rho(zeta([S], v)) = rho(gamma(S, v))$,
where $rho$ is the $alpha$-normalised representation of a source type. A single pair
$S_1 != S_2$ with $[S_1] = [S_2]$ and $rho(gamma(S_1, v)) != rho(gamma(S_2, v))$ refutes it.
Figure 1 gives two such pairs for a stack frame.

#figure(
  kind: image,
  stack(dir: ttb, spacing: 5pt,
    text(size: 7pt, weight: "bold")[(a) one object or two],
    grid(
      columns: (1fr, 1fr), gutter: 4pt,
      rect(inset: 4pt, fill: tone, stroke: 0.4pt + luma(80%))[
        #set text(size: 6.5pt, font: "DejaVu Sans Mono")
        struct { int a; int b; } s;\
        s.a = 1;  s.b = 2;
      ],
      rect(inset: 4pt, fill: tone, stroke: 0.4pt + luma(80%))[
        #set text(size: 6.5pt, font: "DejaVu Sans Mono")
        int a;  int b;\
        a = 1;  b = 2;
      ],
    ),
    down,
    node[both compile to `mov [rbp-8], 1` and `mov [rbp-4], 2`],
    v(4pt),
    text(size: 7pt, weight: "bold")[(b) array or struct],
    grid(
      columns: (1fr, 1fr), gutter: 4pt,
      rect(inset: 4pt, fill: tone, stroke: 0.4pt + luma(80%))[
        #set text(size: 6.5pt, font: "DejaVu Sans Mono")
        uint32_t a[2];\
        a[0] = 1;  a[1] = 2;
      ],
      rect(inset: 4pt, fill: tone, stroke: 0.4pt + luma(80%))[
        #set text(size: 6.5pt, font: "DejaVu Sans Mono")
        struct { uint32_t f0, f1; } s;\
        s.f0 = 1;  s.f1 = 2;
      ],
    ),
    down,
    node[both compile to the same two 4-byte stores at the same offsets],
  ),
  caption: [Two pairs of source programs that compile to identical machine code. No
    intra-procedural analysis can decide merge-versus-split or array-versus-struct from direct
    accesses alone.],
) <fig-impossible>

Both pairs produce the same stores at the same offsets, so no *intra-procedural* analysis can
decide merge-versus-split or array-versus-struct from direct accesses alone. Every design decision
below follows from that: merging requires evidence, array hypotheses require stride evidence, and
each decision carries an evidence list and a confidence.

*The caveat that matters.* As TRex observes, context from *outside* the analysed code can
disambiguate exactly these cases --- callers, or a callee's signature @bosamiya2025trex. That is
the licence for the library prior of §4.7: a mangled callee name is external context, which is why
it escapes an impossibility that binds every observation-driven rule.

*Not claimed.* Source-level type identity, field names, array-versus-struct without stride evidence,
and object identity across functions.

= Related work

  breakable: true,
#figure(
  table(
    columns: (auto, 1fr, auto),
    align: (left, left, left),
    inset: (x: 4pt, y: 3pt),
    stroke: 0.4pt,
    table.header([*System*], [*What it recovers*], [*Stack-local?*]),
    [TRex @bosamiya2025trex], [structural types by co-location, squishy layouts, rounding],
    [no (pointer path)],
    [TIE @lee2011tie], [constraint-based subtyping; uses pointer access as the structure hint],
    [no],
    [WYSINWYX @balakrishnan2007wysinwyx],
    [ASI atoms, strided-interval arrays, bulk-access suppression], [partly (a-locs)],
    [ElWazeer et al. @elwazeer2013stack], [abstract stack frames; structures from pointer+constant],
    [yes, abstract],
    [OSPREY @zhang2021osprey], [probabilistic struct recovery over three hint families],
    [yes, by hints],
    [RecStruct @recstruct2026], [layout nodes with priority merging; 13--18% stack-only types],
    [yes],
    [TIARA @wang2022tiara], [container *identity* of a variable address], [identity only],
    [STILL @wang2026still], [function-level container identity as semantic residue], [identity only],
    [DIRTY @chen2022dirty], [variable types from a DWARF-mined vocabulary], [no layout inference],
    [XTRIDE @seidel2026xtride], [closed vocabulary of real types; layouts copied], [no],
    [TypeForge @noobone2025typeforge], [composite layouts from access patterns], [no library prior],
    [Rolles @rolles2021stl], [instantiates known MSVC container layouts], [manual inputs],
  ),
  caption: [What each system recovers, and whether a function's own frame is in scope. Every row
  except TypeForge was checked against the primary source; TypeForge was checked through its
  public repository and wiki rather than the paper PDF.],
)

Three observations about this landscape. First, *no published system reconstructs a standard-library
container's member layout from binary evidence*; the library-aware systems predict identity
@wang2022tiara @wang2026still or copy a type out of a vocabulary @chen2022dirty @seidel2026xtride.
Second, the closest published statement of our blocker is TIE's: "directly accessing structure fields
is indistinguishable from accessing local variables on the stack. Therefore, we use the access via
pointers as a hint" @lee2011tie. Third, the practical technique is not inference at all: Rolf
Rolles creates the instantiated container types programmatically from the known MSVC layouts, with
`parse_decls` and format strings @rolles2021stl, and a later note shows the result applied to a
whole database with no manual work @rolles2022note. The analyst supplies the two facts the binary
does not contain --- which container, and which element type. Our prior is the same trade, with the
analyst replaced by the callee's mangled name. A recent survey notes that the field has no standard
dataset or evaluation framework @arefin2026survey; the corpus and probe here are offered as one for
this specific problem.

= Design

== Observations

Every operand that resolves to a frame location normalises to one affine address

$ "addr"(o) = "base"(o) + "field"(o) + "stride"(o) dot "idx"(o) $

with the index term optional. The shape survives in the microcode: a loop over
`struct S a[4]` produces `&(v2@8) + (#0x10.8 * xds.8(i.4))`, which carries the base, the field
offset, the stride, the index and the access size in one operand. The lifter destroys it --- the
`mop_a` wrapper loses the size and falls back to an opaque base --- which is why the observer reads
the microcode directly rather than the emitted IL.

== Regions

A *region* is a byte range hypothesised to be one object. Regions are seeded by access bases and by
lvars, extended by evidence, and merged only when an observation spans two of them or a bulk copy
covers them. An address taken *inside* a known lvar is a field observation of that lvar, not a
second object. Two lvars whose byte ranges overlap mark *slot reuse*: the decompiler reused one slot
for two objects with disjoint lifetimes, and the region must not be typed as one aggregate without
evidence.

== Field layout as an exact interval partition

Let a region have observations $O = {(o_i, s_i, tau_i)}$. A cut is *admissible* if no observation
straddles it. The cheapest partition is a shortest path over the sorted admissible cuts, $O(k^2)$
for $k$ cuts, with a per-member cost of Occam's razor plus invented bytes plus uncovered bytes plus
size mismatch plus type conflict, pointer evidence dominating. This replaces the greedy split rule
of the reference implementation, whose same-start rule keeps the longer observation and splits off a
remainder --- and then emits that remainder as a *value* member, which is a field no observation
supports.

#figure(
  kind: image,
  stack(dir: ttb, spacing: 3pt,
    text(size: 6.5pt)[observations: a 4-byte access and a 16-byte access, both at offset 0],
    hrow((
      cell(32pt, 11pt, tone3, "0..4"),
      cell(128pt, 11pt, tone2, "0..16"),
    )),
    v(3pt),
    text(size: 6.5pt)[greedy: the split remainder becomes a *value* member],
    hrow((
      cell(32pt, 11pt, tone3, "value"),
      cell(32pt, 11pt, tone, "pad"),
      cell(96pt, 11pt, tone3, "value"),
      cell(8pt, 11pt, tone3, "v"),
    )),
    v(3pt),
    text(size: 6.5pt)[exact partition: the same cuts, the unobserved tail is padding],
    hrow((
      cell(32pt, 11pt, tone3, "value"),
      cell(32pt, 11pt, tone, "pad"),
      cell(96pt, 11pt, tone3, "value"),
      cell(8pt, 11pt, tone3, "v"),
      cell(56pt, 11pt, tone, "padding"),
    )),
  ),
  caption: [A 24-byte object whose only observations are a 4-byte and a 16-byte access at offset 0.
    The greedy rule stops at the last observed byte and types the split remainder as a member; the
    partition types it as padding and covers the object.],
) <fig-partition>

== Array hypotheses

An array hypothesis is $(e, n, Lambda_e)$. The element size is the greatest common divisor of the
strides, raised to the maximum access size when an access is longer than the stride (WYSINWYX's
`SI2ASI`, which also marks the result approximate); the element template is the partition restricted
to cuts at multiples of $e$; the count is $ceil(|R| / e)$, with a constant loop bound used as a cap
and never as the count. A hypothesis is accepted only with stride evidence, which is what the
impossibility result demands.

== Evidence and gates

#figure(
  table(
    columns: (auto, 1fr, auto),
    align: (left, left, left),
    inset: (x: 4pt, y: 3pt),
    stroke: 0.4pt,
    table.header([*Id*], [*Evidence*], [*Strength*]),
    [E1], [direct access at a frame offset], [weak],
    [E2], [the address of a frame location is taken], [medium],
    [E3], [stride-bearing access rooted at the base], [medium--strong],
    [E4], [constant-size bulk copy over a frame range], [strong for extent],
    [E5], [the decompiler's own lvar], [weak; over-approximates],
    [E6], [the callee's class of `this` is a known library class], [strong for identity],
    [E7], [the callee's parameter has a recovered pointee layout], [medium],
  ),
  caption: [Evidence classes. E1--E5 are observations; E6 and E7 are transferred knowledge.],
)

An aggregate is emitted only with two distinct field offsets or a recovered stride. Bulk evidence
extends and merges regions but never justifies an aggregate on its own, and bulk accesses are
suppressed from field inference (WYSINWYX §4.8): a 32-byte `memcpy` would otherwise shatter an
array into 16-byte fields.

== Callee-pointee hints

An object that is only handed to helpers takes its layout from the helper's parameter pointee, when
the inter-procedural pass has recovered one. This is the only rule allowed to extend a region's
length. The caller-side fallback reads the caller's own argument variable only when the
`(caller, callee)` pair has exactly one call site, because a frame call records the callee address
and not the call site's IL address.

== Library priors

A library layout is not inferred; it is stated. The single inference is that a frame object *is* an
instance of a known class, and the evidence is the callee of a call whose argument 0 is that
object's address. The class of `this` is read from the mangled name:

- `?<member>@?$<class>@<args>@std@@...` --- the scope after the member name is the class;
- `??0<class>...` / `??1<class>...` --- a constructor or destructor names its own class;
- everything else is rejected: function templates (`??$`), operator codes (`??R`), and MSVC's
  helper classes, whose argument 0 is a guard or an eraser rather than the container.

A prior is applied only when corroborated --- the observed extent and the lvar width must not exceed
the class size, and every observed access must fall wholly inside a member --- and a hint whose
address matches no region is dropped rather than attached to a containing region.

#figure(
  kind: image,
  stack(dir: ttb, spacing: 4pt,
    node[mangled callee name, argument 0 is a frame address],
    down,
    node[member name?  `?name@…`, `??0…`, `??1…`],
    down,
    node[the class of `this`: the scope after the member name, or the class after `??0`/`??1`],
    down,
    node[is it `?$<known class>@…@std@@`?],
    grid(
      columns: (1fr, 1fr), gutter: 6pt,
      node[yes: apply the layout, tag `kEvStlPrior`],
      node[no: reject --- helper classes, guards, erasers, lambdas, templates],
    ),
  ),
  caption: [The recogniser's decision. Only the class of `this` counts: a container that merely
    appears among the template arguments does not qualify, which is what keeps MSVC's
    `_Tidy_guard<std::vector<…>>` from being typed as a vector.],
) <fig-thisclass>

= Implementation

The observer walks the microcode once per function and records accesses, calls and lvars into a
side table; it also harvests loop bounds from conditional branches and recognises bulk copies by
callee name and constant size. No IL is changed: the lift golden and the differential gate against
the Rust reference are byte-identical with the feature on.

#figure(
  kind: image,
  stack(dir: ttb, spacing: 3pt,
    node[Hex-Rays microcode at `MMAT_LVARS`],
    down,
    node[frame observer: accesses, calls, lvars, loop bounds --- a side table, no IL change],
    down,
    node[regions: seeded by bases and lvars, merged only on spanning evidence],
    down,
    grid(
      columns: (1fr, 1fr, 1fr), gutter: 4pt,
      node[exact partition (DP)],
      node[array hypotheses],
      node[callee and library priors],
    ),
    down,
    node[structural types, joined with the SSA types of the values],
    down,
    node[serialisation with `extra_bindings`, then write-back],
  ),
  caption: [The pipeline. Everything above the second node is IDA-side and produces no IL; the
    analysis below it is IDA-free and unit-tested without a decompiler.],
) <fig-pipeline>

The analysis is IDA-free and consumes the side table plus the structural types, so it is unit
tested without a decompiler (75 tests). It runs after the aggregate phase and before serialisation;
serialisation gained an optional `extra_bindings` parameter that defaults to empty, so the
differential gate is unaffected. Write-back reuses the existing single-lvar path; a region spanning
several lvars is reported but not bound, because binding it needs `LVINF_SPLIT` and a new locator.

= Evaluation

== Corpus and ground truth

26 binaries, 16 hand-written difficult cases (arrays, arrays of structs and of arrays, bitfields,
bulk copies, linked nodes, packed and mixed-padding structs, unions, STL wrappers, negative
controls), compiled at `/Od` and `/O2` with PDB ground truth. Ground truth is flattened to leaf-level
member offsets; a wrapper whose member at offset 0 covers the whole object is flattened; unions are
opaque for scoring and keep their overlapping members for validation. `validate.py` checks 19
layouts with 0 failures.

== Results

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    inset: (x: 4pt, y: 3pt),
    stroke: 0.4pt,
    table.header([*Corpus*], [matched], [fake fields], [elem], [count], [size exact]),
    [no symbols], [20], [10], [4], [5], [11],
    [with symbols], [*26*], [10], [4], [5], [*15*],
  ),
  caption: [26 binaries, case functions only, region match at IoU $>= 0.5$. False positives: 6 in
  both runs. The six extra matches with symbols are the STL cases, all at field precision and recall
  1.00.],
)

Of 51 ground-truth aggregates, 28 have any evidence the pass can use; the rest are zero-initialised
and only passed by address. Safety counters over the whole corpus: 0 evidence-free merges, 0 bulk
accesses leaked into field inference, 0 injection failures.

== The standard-library wall, measured

#figure(
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, right, right, right, right),
    inset: (x: 4pt, y: 3pt),
    stroke: 0.4pt,
    table.header([*variant*], [stack lvars], [with evidence], [prior-backed], [field P / R]),
    [`/Od`], [123], [0], [27], [1.00 / 1.00],
    [`/Od /Ob2`], [102], [25], [24], [0.96 / 0.90],
    [`/O1`], [47], [22], [2], [0.54 / 0.25],
    [`/O2`], [20], [0], [0], [---],
  ),
  caption: [40 STL usages, case functions only. "Evidence" means two distinct field offsets or a
    stride in the owning function. Field precision and recall are over all case predictions, not only
    the prior-backed ones.],
)

#figure(
  kind: image,
  stack(dir: ltr, spacing: 16pt,
    bars("/Od", 0, 27),
    bars("/Od /Ob2", 25, 24),
    bars("/O1", 22, 2),
    bars("/O2", 0, 0),
  ),
  caption: [Objects with field evidence (left bar) and objects recovered by the library prior (right
    bar). `/Od` has no evidence at all and is recovered entirely by the prior; `/Od /Ob2` has both;
    `/O2` has neither, because the constructors and destructors are inlined away.],
) <fig-wall>

The benchmark question has an answer. `/Od` keeps the objects in the frame but inlines nothing, so
no field of a wrapper is ever read in the owning function and only the prior can recover them --- 27
objects, exactly. `/Od /Ob2` inlines the accessors without promoting the object, so both routes work.
`/O2` inlines the constructors and destructors too: no call survives to carry a prior, and the
object is only zero-initialised, leaving 20 stack lvars in the whole binary and nothing to recover.

== What symbols are worth

The corpus was scored twice, once with function names and once without. Names act through three
channels: the library prior (which needs the callee's name), the decompiler's own typing of calls (a
named callee gets a prototype, so the argument gets a type, which feeds both the callee-pointee hint
and the field-value types), and rendering (an applied struct type names the locals after its
members). The second channel is measurable independently of the prior:
`stl_optional_variant_od` goes from 0 to 2 matched objects, neither of them prior-backed, and
`plain_array_fills_od` improves in element size, count and emitted size.

Names do not create access evidence. At `/O2` *with* names the pass recovers nothing, because no
call survives to carry a prior and no field is read.

== Ablations

#figure(
  table(
    columns: (auto, auto, auto, auto),
    align: (left, right, right, right),
    inset: (x: 4pt, y: 3pt),
    stroke: 0.4pt,
    table.header([*variant*], [matched], [fake fields], [size exact]),
    [exact partition (default)], [20], [10], [11],
    [greedy split rule], [20], [10], [9],
    [exact + zero-write-as-padding], [16], [7], [10],
  ),
  caption: [The two layouts agree on which regions are aggregates and on every field they both
  emit; they differ in the tail, where the greedy rule stops at the last observed byte.],
)

The greedy rule loses two exact sizes because it truncates the unobserved tail --- `case_bulk_copy`
yields 17 bytes against a 24-byte object --- while the partition emits the trailing padding.
Treating a zero-write-only field as padding removes three fake fields and costs four aggregates, so
it stays off by default.

The prior's own ablation is the recogniser rule: "a known container appears somewhere in the name"
gives 34 aggregates, 32 matched, field precision 0.92; the class-of-`this` rule gives 27, all
matched, precision 1.00.

== Threats to validity

The ground truth is one toolchain (MSVC 14.44 x64); the library table encodes that toolchain's
layouts, and a different version may place `_Mysize` or the SSO union elsewhere. The corpus is
hand-written rather than sampled from real projects, so the ratio of observable to unobservable
objects is a property of the cases, not of the world --- which is why observability is reported
separately from recovery. The prior needs function names; without them the STL result is zero, and
that is a property of the method, not of the measurement.

= Limitations

Multi-lvar regions are recovered and reported but not bound to a variable. Arrays the decompiler
splits into per-element lvars are not rejoined. Reads through a register-held pointer are invisible
to a frame observer. Element-dependent wrappers (`optional`, `variant`, `pair`, `tuple`, `array`,
`function`) are outside the fixed-layout table. Prior pointer members print as integers rather than
as `T *`, because the synthetic pointer type carries no capability through rounding. Half of the
hints (25 of 52) reach no region, because the hinted address is an interior pointer such as
`&v._Mylast`.

= Mechanised claims

Three claims in this paper are machine-checked in Lean 4 (`research/paper/proofs/StackAggregates.lean`,
checked with `lean` 4.36). The model is deliberately small: a frame is a list of objects
`(lo, hi, kind)`, an observation is `(offset, size)`, and a trace-only analysis is a function
`Trace → Layout`.

```lean
theorem no_trace_only_recovery (f : TraceOnly) :
    ¬ (f [⟨0, 4⟩, ⟨4, 4⟩] = oneStruct ∧ f [⟨0, 4⟩, ⟨4, 4⟩] = twoScalars)

theorem greedy_invents_an_unsupported_member :
    greedySameStart ⟨0, 4⟩ ⟨0, 16⟩ = [⟨0, 4, false⟩, ⟨4, 12, false⟩] ∧
    observedStart [⟨0, 4⟩, ⟨0, 16⟩] 4 = false ∧
    partitionOf = [⟨0, 4, false⟩, ⟨4, 12, true⟩]

theorem layout_table_tiles :
    tiles vectorLayout 0 24 = true ∧ tiles stringLayout 0 32 = true ∧
    tiles mapLayout 0 16 = true ∧ tiles dequeLayout 0 40 = true ∧
    tiles sharedPtrLayout 0 16 = true ∧ tiles uniquePtrLayout 0 8 = true ∧
    tiles unorderedMapLayout 0 64 = true
```

The first is the impossibility of §2, stated as a property of any function from traces to
layouts; `decompositions_differ` and `trace_is_explained_by_all_three` establish that the two
decompositions really are different and really do explain the same trace. The second is the
measured defect of §4.3: the greedy same-start rule emits a 12-byte *value* member at offset 4
although no observation starts there, while the exact partition marks the same bytes as padding.
The third is the soundness condition the prior relies on.

That third theorem found a defect. The `unordered_map` layout in the table had a four-byte hole at
offset 4 (its fields were `(0,4), (8,8), …`), so the emitted type would not have covered the
object; the proof failed until a padding member was added, and the unit test that "checked" tiling
only compared the covered total against the size, which the hole satisfied. Both are fixed, and
the test now checks contiguity and exact coverage.

The escape from the first theorem is also formalised: `external_context_separates` shows that a
function taking the callee name *and* the trace can answer the two decompositions differently,
which is precisely the licence the library prior uses.

= Conclusion

A function's frame can be reconstructed from microcode evidence, and the reconstruction is an exact
interval partition rather than a greedy split. The interesting part is where the evidence runs out:
for standard-library wrappers there is none at all, and the only sound route is to state the layout
and prove --- from the callee's class of `this` --- that the object is what the layout describes.
That proof is what separates 27 correct objects from 34 objects of which three are MSVC's guard
pointers typed as containers.

#bibliography("refs.bib", style: "ieee", title: [References])

]
