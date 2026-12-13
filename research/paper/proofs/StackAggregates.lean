/-
  Mechanised claims from "Stack-Local Aggregate Reconstruction with Library Priors".

      lean research/paper/proofs/StackAggregates.lean

  Three of the paper's claims are formalised here:

  1.  §2  No analysis that sees only a frame's access trace can recover the object
          decomposition: two source programs with different decompositions produce the
          same trace.  (`no_trace_only_recovery`)

  2.  §4.3  The reference implementation's greedy same-start rule turns the split
          remainder of a wide access into a *value* member, although no observation
          starts there.  (`greedy_invents_an_unsupported_member`)

  3.  §4.7  A library prior is only usable if its layout tiles the object exactly;
          the table does, for every container in it.  (`layout_table_tiles`)

  The model is deliberately small: a frame is a list of objects, an observation is an
  offset and a size, and "the analysis sees the trace" is modelled by a function from
  traces to layouts.  Nothing here depends on the implementation; it is a statement
  about what a trace-only analysis can and cannot do.
-/

namespace StackAggregates

/-! ## Objects, observations, traces -/

/-- How a source declaration used a byte range.  The tag is what an analysis cannot see. -/
inductive Kind
  | scalar
  | struct
  | array
  deriving DecidableEq, Repr

/-- A declared object: a half-open byte range plus the kind the source gave it. -/
structure Obj where
  lo   : Nat
  hi   : Nat
  kind : Kind
  deriving DecidableEq, Repr

/-- An observation the analysis actually gets: an offset and a byte count. -/
structure Obs where
  off  : Nat
  size : Nat
  deriving DecidableEq, Repr

/-- A layout is a decomposition of the frame into objects. -/
abbrev Layout := List Obj

/-- A trace is the list of accesses the analysis observes. -/
abbrev Trace := List Obs

/-- An access lies inside an object. -/
def inside (o : Obj) (x : Obs) : Bool :=
  decide (o.lo ≤ x.off) && decide (x.off + x.size ≤ o.hi)

/-- A layout explains a trace when every access falls inside one of its objects. -/
def explains (l : Layout) (t : Trace) : Bool :=
  t.all (fun x => l.any (fun o => inside o x))

/-! ## §2  The impossibility, mechanised -/

/-- The paper's first counterexample: one struct, or two independent locals. -/
def oneStruct : Layout := [⟨0, 8, .struct⟩]

def twoScalars : Layout := [⟨0, 4, .scalar⟩, ⟨4, 8, .scalar⟩]

/-- The paper's second counterexample: an array of two, or a struct of two fields. -/
def oneArray : Layout := [⟨0, 8, .array⟩]

/-- Both decompositions differ, and both explain the same trace. -/
theorem decompositions_differ :
    oneStruct ≠ twoScalars ∧ oneStruct ≠ oneArray := by
  decide

theorem trace_is_explained_by_all_three :
    explains oneStruct  [⟨0, 4⟩, ⟨4, 4⟩] = true ∧
    explains twoScalars [⟨0, 4⟩, ⟨4, 4⟩] = true ∧
    explains oneArray   [⟨0, 4⟩, ⟨4, 4⟩] = true := by
  decide

/-- An analysis that sees only the trace is a function from traces to layouts. -/
abbrev TraceOnly := Trace → Layout

/-- **Main theorem.**  No trace-only analysis can be correct for both decompositions of
    the same frame: the two programs compile to the same accesses, so the analysis
    receives one input and would have to produce two different answers. -/
theorem no_trace_only_recovery (f : TraceOnly) :
    ¬ (f [⟨0, 4⟩, ⟨4, 4⟩] = oneStruct ∧ f [⟨0, 4⟩, ⟨4, 4⟩] = twoScalars) := by
  rintro ⟨h₁, h₂⟩
  have h : oneStruct = twoScalars := h₁.symm.trans h₂
  exact (by decide : oneStruct ≠ twoScalars) h

/-- The same statement for the array-versus-struct pair. -/
theorem no_trace_only_recovery_array (f : TraceOnly) :
    ¬ (f [⟨0, 4⟩, ⟨4, 4⟩] = oneArray ∧ f [⟨0, 4⟩, ⟨4, 4⟩] = oneStruct) := by
  rintro ⟨h₁, h₂⟩
  have h : oneArray = oneStruct := h₁.symm.trans h₂
  exact (by decide : oneArray ≠ oneStruct) h

/-- The escape hatch the paper uses: the impossibility binds a *trace-only* analysis.  When the
    callee's name is part of the input, the same trace can be answered two ways. -/
theorem external_context_separates (f : String → Trace → Layout)
    (h₁ : f "vector" [⟨0, 4⟩, ⟨4, 4⟩] = oneStruct)
    (h₂ : f "scalar" [⟨0, 4⟩, ⟨4, 4⟩] = twoScalars) :
    f "vector" [⟨0, 4⟩, ⟨4, 4⟩] ≠ f "scalar" [⟨0, 4⟩, ⟨4, 4⟩] := by
  rw [h₁, h₂]
  decide

/-! ## §4.3  The greedy same-start rule invents a member -/

/-- A member of a recovered layout, with the padding flag the printer uses. -/
structure Member where
  off     : Nat
  size    : Nat
  padding : Bool
  deriving DecidableEq, Repr

/-- The reference implementation's same-start rule, as measured: the shorter access
    keeps the start and the longer one is split, leaving a remainder. -/
def greedySameStart (a b : Obs) : List Member :=
  if a.off = b.off then
    if a.size ≤ b.size then
      [⟨a.off, a.size, false⟩, ⟨a.off + a.size, b.size - a.size, false⟩]
    else
      [⟨b.off, b.size, false⟩, ⟨b.off + b.size, a.size - b.size, false⟩]
  else
    [⟨a.off, a.size, false⟩, ⟨b.off, b.size, false⟩]

/-- Does any observation start at this offset? -/
def observedStart (t : Trace) (off : Nat) : Bool :=
  t.any (fun x => decide (x.off = off))

/-- The exact partition marks the same remainder as padding. -/
def partitionOf : List Member := [⟨0, 4, false⟩, ⟨4, 12, true⟩]

/-- **The defect.**  For a 4-byte and a 16-byte access at the same offset, the greedy
    rule emits a 12-byte *value* member at offset 4, although no observation starts
    there; the exact partition emits the same bytes as padding. -/
theorem greedy_invents_an_unsupported_member :
    greedySameStart ⟨0, 4⟩ ⟨0, 16⟩ = [⟨0, 4, false⟩, ⟨4, 12, false⟩] ∧
    observedStart [⟨0, 4⟩, ⟨0, 16⟩] 4 = false ∧
    partitionOf = [⟨0, 4, false⟩, ⟨4, 12, true⟩] := by
  decide

/-! ## §4.7  A library prior must tile its object -/

/-- Total bytes covered by a member list. -/
def covered (ms : List Member) : Nat :=
  ms.foldl (fun acc m => acc + m.size) 0

/-- Members are contiguous and start where the object starts. -/
def isContiguous : List Member → Bool
  | []            => true
  | [_]           => true
  | a :: b :: rest => decide (a.off + a.size = b.off) && isContiguous (b :: rest)

/-- A layout tiles `[lo, hi)` when it is contiguous, starts at `lo`, and covers exactly
    `hi - lo` bytes: no gap and no overlap. -/
def tiles (ms : List Member) (lo hi : Nat) : Bool :=
  isContiguous ms
    && (match ms with | [] => false | m :: _ => decide (m.off = lo))
    && decide (covered ms = hi - lo)

/-- The layouts of `src/analysis/stl_prior.cpp`, in the same order as the table. -/
def vectorLayout : List Member := [⟨0, 8, false⟩, ⟨8, 8, false⟩, ⟨16, 8, false⟩]

def stringLayout : List Member := [⟨0, 16, false⟩, ⟨16, 8, false⟩, ⟨24, 8, false⟩]

def mapLayout : List Member := [⟨0, 8, false⟩, ⟨8, 8, false⟩]

def dequeLayout : List Member :=
  [⟨0, 8, false⟩, ⟨8, 8, false⟩, ⟨16, 8, false⟩, ⟨24, 8, false⟩, ⟨32, 8, false⟩]

def sharedPtrLayout : List Member := [⟨0, 8, false⟩, ⟨8, 8, false⟩]

def uniquePtrLayout : List Member := [⟨0, 8, false⟩]

def unorderedMapLayout : List Member :=
  [⟨0, 4, false⟩, ⟨4, 4, true⟩, ⟨8, 8, false⟩, ⟨16, 8, false⟩, ⟨24, 8, false⟩,
   ⟨32, 8, false⟩, ⟨40, 8, false⟩, ⟨48, 8, false⟩, ⟨56, 8, false⟩]

/-- **Soundness of the table.**  Every layout in the prior tiles its own object, which
    is the property the pass relies on when it applies a prior to a region. -/
theorem layout_table_tiles :
    tiles vectorLayout        0 24  = true ∧
    tiles stringLayout        0 32  = true ∧
    tiles mapLayout           0 16  = true ∧
    tiles dequeLayout         0 40  = true ∧
    tiles sharedPtrLayout     0 16  = true ∧
    tiles uniquePtrLayout     0 8   = true ∧
    tiles unorderedMapLayout  0 64  = true := by
  decide

/-- A prior is dropped when the object is larger than the layout claims: a 32-byte
    object cannot be a 24-byte `std::vector`. -/
theorem prior_rejects_a_larger_object :
    decide (covered vectorLayout = 32 - 0) = false := by
  decide

end StackAggregates
