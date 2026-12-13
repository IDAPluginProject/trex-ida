# Stack-aggregate benchmark corpus

Corpus, ground-truth dumper and headless runner for the intra-procedural
**stack-local aggregate type-recovery** feature of the `trexida` IDA plugin.

The feature under test answers one question per stack slot: *is this slot part of a
struct, an array, an array of structs, or just a blob?* The benchmark therefore needs

1. **binaries whose stack frames contain hard aggregate shapes**, and
2. **compiler ground truth** for those frames - the exact struct layout, the exact
   element count, the exact stack offset of every local.

Ground truth comes from the PDB, not from the plugin: IDA's PDB plugin turns the
compiler's local-variable records into IDA frame members, so each stack local gets its
source-level name, its exact stack offset and its exact type.

---

## Quick start

```bat
:: once: build the corpus (25 binaries)
python tests\bench\stackagg\run.py
:: or build only
tests\bench\stackagg\build.bat
:: re-run the analysis + ground truth on the existing binaries
python tests\bench\stackagg\run.py --no-build
```

`run.py` builds (unless `--no-build`), dumps the ground truth of every binary, runs the
plugin on every binary and prints the summary table plus the ground-truth validation
table. It is re-runnable: every step overwrites its own output.

Requirements: MSVC 2022 (`cl.exe` on the path, or the `vcvars64.bat` call inside
`build.bat`), IDA Pro 9.5 with the `trexida` plugin deployed to `%IDADIR%\plugins`, and
`msdia140.dll` **not** required (the `PDBIDA` provider is used, which is built into the
PDB plugin).

Environment: `IDADIR` selects the IDA installation (default `D:\tools\IDA 9.5`).

---

## Layout

```
tests/bench/stackagg/
  cases/            16 self-contained C++ translation units, one per shape
  build.bat         compiles every case with MSVC
  groundtruth.py    IDAPython script: binary + PDB -> compiler ground truth JSON
  drive.py          IDAPython script: runs the plugin's action inside IDA
  run.py            build -> ground truth -> plugin -> summary
  validate.py       checks the ground truth against the layouts the source declares
  build/            generated: <case>_od.exe, <case>_o2.exe and their .pdb files
  results/          generated: <case>.groundtruth.json, <case>/*.trex.*
```

### Exact commands

```bat
:: build every case (16 x /Od, 9 x /O2)
tests\bench\stackagg\build.bat

:: ground truth for one binary (this is what run.py does)
set TREXIDA_GT_OUT=<out>\struct_mixed_padding_od.groundtruth.json
set TREXIDA_GT_PDB=<build>\struct_mixed_padding_od.pdb
set TREXIDA_GT_FOCUS=^case_
"D:\tools\IDA 9.5\idat.exe" -A -L<out>\gt.log -Sgroundtruth.py ^
    -o<tmp>\struct_mixed_padding_od.i64 build\struct_mixed_padding_od.exe

:: plugin run for one binary (PDB disabled on purpose)
set TREXIDA_OUTPUT_DIR=<out>\struct_mixed_padding_od
set TREXIDA_OP=2
"D:\tools\IDA 9.5\idat.exe" -A -L<out>\ida.log -Opdb:off -Sdrive.py ^
    -o<out>\struct_mixed_padding_od\struct_mixed_padding_od.i64 ^
    build\struct_mixed_padding_od.exe

:: ground truth vs. source
python tests\bench\stackagg\validate.py
```

The ground-truth session loads the binary **with** its PDB (the plugin is on by default
and picks the `.pdb` up next to the executable). The analysis session loads it **without**
the PDB (`-Opdb:off`), so the plugin sees the same bytes a user would: no type
information, no local names, no debug directory. Each session uses its own database file,
so the ground truth can never leak into the analysis.

---

## Build flags

Per binary:

| flag | why |
| --- | --- |
| `/nologo /std:c++20 /EHsc /W3` | language and diagnostics |
| `/GS-` | no stack cookies: the frame has no `__security_cookie` slot to confuse the layout |
| `/MD` | dynamic CRT: the executable stays small (12 KB), so the IDA analysis stays fast |
| `/Zi` | debug info in the PDB |
| `/link /DEBUG` | the executable carries the PDB reference, so IDA can validate the PDB against it |
| `/link /INCREMENTAL:NO` | no incremental linking: an incremental link emits a jump stub for every exported function, which hides the real frame |
| `/Od` (all cases) | locals stay in the frame, the PDB keeps the local-variable records |
| `/O2 /Oy-` (9 cases) | optimized, but the frame pointer is kept so stack offsets stay trackable (`/Oy-` is the MSVC analogue of `-fno-omit-frame-pointer`) |

`/Oy-` matters: SURE '25 defines its evaluation unit as "a variable is uniquely
identified by an offset within a function's stack frame", which is only true when the
frame is walkable.

The `.pdb` sits next to every `.exe` in `build/`: that is where IDA's PDB plugin looks
for it.

---

## The cases

Each case is one translation unit with one or two exported functions whose locals are all
reachable in a single function. Every local reaches a `volatile` sink or an exported
function, so the compiler cannot fold it away.

| case | shape | ground truth of interest |
| --- | --- | --- |
| `struct_mixed_padding` | struct with mixed field sizes and alignment padding in both directions | `Mixed {char;int32;double;char;int16}` - 24 bytes, padding after `c` and after `e`; `Mixed2 {double;char;int32}` - 16 bytes |
| `struct_nested` | struct with a nested by-value struct, two levels deep | `Nested {Inner;Inner*;int32[4]}` - 40 bytes; `Outer {Nested;char;double}` - 56 bytes; the pointer member points at the nested member, so pointer and aggregate must not be merged |
| `struct_array_member` | struct with an array member, and a struct with an array of structs | `WithArray {int32[8];double;char}` - 48 bytes; `WithPointers {Point[4];int32}` - 36 bytes |
| `array_of_structs` | array of structs addressed by a loop index *and* by a constant index | `Rec {int32;double;char}` - 24 bytes; `Rec recs[5]` - 120 bytes; the constant index proves the element size, the loop index only proves a range |
| `plain_array_fills` | plain arrays filled three ways | `int32[16]` by loop, `int32[32]` by `memset`, `int32[16]` copied by `memcpy` from a second stack array |
| `array_of_arrays` | 2-D and 3-D arrays, plus a struct containing a 2-D array | `int32[3][4]` (stride 16), `int32[2][3][2]`, `Board {int32[4][4];double}` - 72 bytes |
| `union_overlap` | union whose members overlap at offset 0 | `Overlap {int32;double;char[16]}` - all members at offset 0, size 16; `Holder {Overlap;int32}` - 24 bytes |
| `bitfield_struct` | bitfield struct, MSVC allocation order | `Flags {u32:1;u32:3;u32:12;u32:16}` - one 4-byte unit, bit offsets 0/1/4/16; `Mixed {u32:1;u32:31;int32;double}` - 16 bytes |
| `packed_struct` | `#pragma pack(1)` and `pack(2)` structs | `Packed1 {char;int32;double}` - 13 bytes, members at 0/1/5; `Packed2 {int16;int32}` - 6 bytes; `Packed3 {char;uint16}` - 3 bytes |
| `linked_nodes` | pointer-linked nodes on the stack | `Node {int32;Node*}` - 16 bytes; `a.next = &b`, and a three-node list `a -> b -> c -> null`; the pointee is a stack object, so the layout comes from the type, not from a dereference |
| `stl_vector_string` | MSVC STL locals | `std::vector<int>` - 24 bytes; `std::string` (SSO) - 32 bytes |
| `stl_map_shared` | MSVC STL locals | `std::map<int,int>` - 48 bytes; `std::shared_ptr<int>` - 16 bytes |
| `stl_optional_variant` | MSVC STL locals | `std::optional<int>` - 8 bytes; `std::variant<int,double>` - 16 bytes |
| `stl_array_function` | MSVC STL locals | `std::array<int,8>` - 32 bytes (the payload really is in the frame); `std::function<int(int)>` - 32 bytes |
| `negative_controls` | two shapes that must **not** be merged | `left[8]` and `right[8]`, adjacent and the same size, written by separate loops (TIE's impossibility result); `first[8]` and `second[4]` with disjoint lifetimes in one slot (TIARA's precision loss) |
| `bulk_copy_init` | objects initialised in bulk instead of field by field | `Payload {int32;double;char}` - 24 bytes, filled with `memset`, copied with `memcpy`, and pre-filled with the `0xCC` debug pattern |

The `/O2` variants exist for: `struct_mixed_padding`, `struct_nested`,
`struct_array_member`, `array_of_structs`, `plain_array_fills`, `union_overlap`,
`bitfield_struct`, `packed_struct`, `linked_nodes` (9 cases, the contract asks for 6).

---

## Measured ground-truth shape

`groundtruth.py` writes one JSON per binary:

```json
{
  "binary": "build/struct_mixed_padding_od.exe",
  "pdb": "build/struct_mixed_padding_od.pdb",
  "ground_truth_partial": false,
  "stats": { "functions": 117, "functions_with_frame": 45,
             "functions_with_pdb_locals": 7, "functions_partial": 110 },
  "functions": [
    { "ea": 5368723120,
      "name": "case_mixed_padding",
      "frsize": 56,
      "has_pdb_locals": true,
      "ground_truth_partial": false,
      "unnamed_frame_slots": 0,
      "lvars": [
        { "name": "n", "stkoff": 0, "size": 16, "type": "Mixed2",
          "is_array": false, "elem_size": 0, "elem_count": 0,
          "fields": [ { "offset": 0, "size": 8, "name": "d", "type": "long double" },
                      { "offset": 8, "size": 1, "name": "c", "type": "char" },
                      { "offset": 12, "size": 4, "name": "i", "type": "int" } ] }
      ],
      "hexrays_lvars": [ { "name": "n", "stkoff": 0, "size": 16, "type": "Mixed2" } ] }
  ]
}
```

* `lvars` is the compiler ground truth: the IDA frame members that carry a source-level
  name, i.e. exactly the locals the PDB describes. `stkoff` is the byte offset inside
  the frame, the same coordinate the plugin reports its stack aggregates in.
* `fields` come from the real `tinfo_t` UDT member data - `offset` and `size` are IDA's
  own numbers, never a textual guess. A nested aggregate keeps its type text and gains a
  `nested_fields` list one level down; an array member of structs gains `elem_type`,
  `elem_size` and `elem_fields`.
* `hexrays_lvars` is the decompiler's own view of the same frame, kept for
  cross-checking. It is *not* the ground truth: Hex-Rays widens arrays (`int[8]` becomes
  `int[12]`), so the PDB numbers are the ones to score against.
* `ground_truth_partial` is `true` when a focused function (`^case_` by default) has no
  PDB-named local at all: the compiler promoted the locals to registers and the PDB lost
  the local-variable records. This is the normal `/O2` outcome (ByteTR measured the same
  move from stack to registers at `-O1` and above) and is reported rather than papered
  over.

### Which binaries have complete ground truth

Measured with `run.py --no-build` on this machine (MSVC 14.44, IDA 9.5):

| binary | ground truth | why |
| --- | --- | --- |
| `struct_mixed_padding_od` | complete | |
| `struct_nested_od` | complete | |
| `struct_array_member_od` | complete | |
| `array_of_structs_od` | complete | |
| `array_of_structs_o2` | complete | `recs[5]` still lives in the frame |
| `plain_array_fills_od` | complete | |
| `array_of_arrays_od` | complete | |
| `union_overlap_od` | complete | |
| `union_overlap_o2` | complete | |
| `bitfield_struct_od` | complete | |
| `packed_struct_od` | complete | |
| `linked_nodes_od` | complete | |
| `linked_nodes_o2` | complete | |
| `struct_nested_o2` | complete | |
| `stl_vector_string_od` | complete | |
| `stl_map_shared_od` | complete | |
| `stl_optional_variant_od` | complete | |
| `stl_array_function_od` | complete | |
| `negative_controls_od` | complete | |
| `bulk_copy_init_od` | complete | |
| `struct_mixed_padding_o2` | **partial** | the whole frame is gone: the locals are in registers |
| `struct_array_member_o2` | **partial** | same |
| `bitfield_struct_o2` | **partial** | same |
| `packed_struct_o2` | **partial** | same |
| `plain_array_fills_o2` | **partial** | `case_fill_loop` and `case_fill_memset` lost their locals; `case_fill_memcpy` kept `src` |

The `/O2` cases that stay complete are the ones whose objects are still address-taken or
still live in the frame (the `recs[5]` array, the linked list nodes, the union).

### Validation against the source

`validate.py` compares the PDB-derived layouts with the layouts the case sources
declare (MSVC x64 rules: natural alignment, tail padding, `#pragma pack` overriding
alignment). The expected layouts are written by hand from the sources, so a mistake in
the dumper shows up as a failure. Current result: **19 struct layouts checked, 0
failures** (`Mixed`, `Mixed2`, `Inner`, `Nested`, `Outer`, `Point`, `WithArray`,
`WithPointers`, `Rec`, `Overlap`, `Holder`, `Flags`, `Mixed` (bitfields), `Packed1`,
`Packed2`, `Packed3`, `Node`, `Board`, `Payload`).

---

## What the plugin produced

`run.py` collects the plugin's artifacts per binary into `results/<binary>/`:

* `<binary>.trex.structural` - the machine-readable result
* `<binary>.trex.c` - the C-like reconstruction
* `<binary>.trex.vars.tsv` - the variable report (IDA base type vs. inferred type)
* `<binary>.trex.stack.tsv` - the stack-aggregate report: base offset, size, hypothesis
  (`struct` / `array` / `array_of_struct` / `blob`), element size and count, evidence
  count, confidence, and the recovered field list (`offset:size:val|pad`)

The plugin's stack offsets and the ground truth's `stkoff` are the same coordinate, so
the two can be compared directly. For example, in `negative_controls_od`
(`case_adjacent_same_size`) the ground truth says `left` is at offset 8 with size 32 and
`right` at offset 40 with size 32, and the plugin reports two separate 32-byte
aggregates at offsets 8 and 40 - it did not merge them.

---

## Notes and limits

* `results/` and `build/` are generated and git-ignored.
* The ground truth describes the **frame** of the function. A local that the compiler
  promoted to a register has no frame slot and therefore no ground truth; that is the
  `ground_truth_partial` case, and it is not worked around.
* `long double` in the dumped type names is MSVC's `double` (8 bytes): IDA's PDB
  provider maps the PDB's `double` onto IDA's `long double` spelling. The **sizes** are
  the correct 8 bytes, which is what the layout comparison uses.
* The corpus is deliberately small (12 KB per executable). A scoring run over all 25
  binaries takes about three minutes end to end, most of it in the two IDA sessions per
  binary.
