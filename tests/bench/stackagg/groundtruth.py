"""Dump compiler ground truth for stack-local aggregates from a binary and its PDB.

Driven by tests/bench/stackagg/run.py:

    idat.exe -A -L<log> -Sgroundtruth.py <binary.exe>

The PDB must sit next to the binary: IDA's PDB plugin picks it up while the file is
loaded and turns the PDB's local-variable records into IDA frame members, so each stack
local gets its source-level name, its exact stack offset and its exact type.

Required environment:
    TREXIDA_GT_OUT   path of the JSON file to write
Optional:
    TREXIDA_GT_PDB    expected PDB path, recorded in the JSON for traceability
    TREXIDA_GT_FOCUS  regular expression; only functions whose name matches it decide
                      whether the binary's ground truth is partial (the corpus' own
                      functions, not the CRT's)

The JSON shape is:

    {
      "binary": "...",
      "pdb": "...",
      "ground_truth_partial": false,
      "functions": [
        { "ea": 4198400,
          "name": "case_mixed_padding",
          "frsize": 56,
          "has_pdb_locals": true,
          "ground_truth_partial": false,
          "lvars": [
            { "name": "m", "stkoff": 16, "size": 24, "type": "Mixed",
              "is_array": false, "elem_size": 0, "elem_count": 0,
              "fields": [ { "offset": 0, "size": 1, "name": "c", "type": "char" } ] }
          ],
          "hexrays_lvars": [ ... ] }
      ]
    }

`lvars` is the compiler ground truth: the IDA frame members that carry a source-level
name, i.e. the locals the PDB describes. `hexrays_lvars` is the decompiler's own view of
the same frame (stack-located lvars only) and is kept for cross-checking.

Field offsets and sizes always come from the real `tinfo_t` UDT member data, never from a
textual guess. Nested aggregates keep their type text and gain a `nested_fields` list one
level down.

Partial ground truth
--------------------
A frame slot that the PDB does not name is a slot IDA guessed on its own (`var_58`). That
means the PDB's local-variable records are missing for that function - the compiler
optimised the local away or never emitted a record for it. Such a function is marked
`ground_truth_partial`; the binary is partial when any of the focused functions is.
"""

import json
import os
import re
import sys

import ida_auto
import ida_funcs
import ida_hexrays
import ida_typeinf
import idautils
import idc

# Names IDA generates for stack slots it found on its own ("var_58", "arg_0", ...).
# A frame member whose name does not look like that came from the PDB.
_AUTO_NAME = re.compile(
    r"^(var|arg|loc|unk|stk)_[0-9A-Fa-f]+$"
    r"|^__return_address$"
    r"|^<arguments_\d+>$"
    r"|^___"
)


def fail(message):
    sys.stderr.write("groundtruth: %s\n" % message)
    idc.qexit(1)


def type_name(tif):
    """The TIL spelling of a type, falling back to the plain type string."""
    try:
        name = tif.get_type_name()
    except Exception:
        name = None
    if name:
        return str(name)
    try:
        return str(tif)
    except Exception:
        return ""


def is_auto_name(name):
    """True for the placeholder names IDA invents for unnamed frame slots."""
    return bool(_AUTO_NAME.match(name))


def _relative(path):
    """A path relative to the corpus directory, so the dump does not depend on where
    the repository lives."""
    if not path:
        return ""
    base = os.path.dirname(os.path.abspath(__file__))
    try:
        return os.path.relpath(path, base).replace("\\", "/")
    except ValueError:
        return path.replace("\\", "/")


def member_fields(tif, depth=0, base=0, flatten=True):
    """The canonical *flat* member layout of `tif`.

    The pass recovers leaf-level fields at byte offsets, so the ground truth has to be leaf-level
    too. Two things therefore get flattened:

    * a *wrapper* aggregate - a member that covers the whole object at offset 0. MSVC's STL keeps
      the real layout inside one (`_Tree` -> `_Compressed_pair` -> ...), so a `std::map` would
      otherwise be reported as one opaque field. IDA also lists a 1-byte placeholder for an empty
      base next to such a member; flattening the covering member drops it.
    * a nested struct member, whose own members are lifted into the parent layout.

    Unions and arrays stay opaque: their members overlap or repeat, so there is no single layout to
    report (an array member carries its element information instead).

    `flatten=False` returns the layout exactly as the type declares it, which is what
    `validate.py` checks against the source; scoring uses the flattened form.
    """
    fields = []
    if not tif.is_udt():
        return fields
    members = list(tif.iter_udt())
    if flatten and depth < 8:
        for member in members:
            inner = member.type
            if (int(member.offset) == 0 and inner.is_udt() and not inner.is_union()
                    and int(inner.get_size()) == int(tif.get_size())):
                return member_fields(inner, depth + 1, base)
    for member in members:
        offset = base + int(member.offset) // 8
        mtype = member.type
        if flatten and mtype.is_udt() and not mtype.is_union() and depth < 8:
            nested = member_fields(mtype, depth + 1, offset)
            if nested:
                fields.extend(nested)
                continue
        entry = {
            "offset": offset,
            "size": int(mtype.get_size()),
            "name": str(member.name),
            "type": type_name(mtype),
        }
        if member.is_bitfield():
            # For a bitfield the member offset is a bit offset inside the allocation
            # unit and the member size is a bit width; both are reported separately.
            entry["bitfield"] = True
            entry["bit_offset"] = int(member.offset)
            entry["bit_size"] = int(member.size)
        if mtype.is_udt():
            entry["nested_fields"] = member_fields(mtype, depth + 1, offset)
        elif mtype.is_array():
            # An array member of structs (`Point pts[4]`): the element layout is what
            # a scoring run needs, and the element type is not a member of the
            # containing struct, so it is reported here.
            entry["is_array"] = True
            try:
                element = mtype.get_array_element()
            except Exception:
                element = None
            if element is not None:
                entry["elem_type"] = type_name(element)
                entry["elem_size"] = int(element.get_size())
                if entry["elem_size"] > 0:
                    entry["elem_count"] = int(entry["size"]) // entry["elem_size"]
                if element.is_udt():
                    entry["elem_fields"] = member_fields(element, depth + 1, 0)
        fields.append(entry)
    return fields


def drop_contained(fields):
    """Remove members whose byte range is contained in another member's range.

    IDA lists an empty base class as a 1-byte member that sits inside the member it inherits into;
    it is not a field of its own.
    """
    kept = []
    for i, a in enumerate(fields):
        a0, a1 = a["offset"], a["offset"] + max(a["size"], 1)
        contained = False
        for j, b in enumerate(fields):
            if i == j or b.get("bitfield"):
                continue
            b0, b1 = b["offset"], b["offset"] + max(b["size"], 1)
            if (b0 <= a0 and a1 <= b1) and (b1 - b0) > (a1 - a0):
                contained = True
                break
        if not contained:
            kept.append(a)
    return kept


def describe_type(tif):
    """The size/array information of one type."""
    info = {
        "size": int(tif.get_size()),
        "is_array": bool(tif.is_array()),
        "elem_size": 0,
        "elem_count": 0,
    }
    if tif.is_array():
        try:
            element = tif.get_array_element()
            elem_size = int(element.get_size())
            info["elem_size"] = elem_size
            if elem_size > 0:
                info["elem_count"] = int(info["size"]) // elem_size
            info["elem_type"] = type_name(element)
            # An array of structs carries the element layout, which is what a scoring
            # run needs: the element's own fields, one level deep.
            if element.is_udt():
                info["elem_fields"] = member_fields(element)
        except Exception:
            pass
    return info


def frame_locals(pfn):
    """The compiler's stack locals of one function, taken from its IDA frame.

    Only frame slots below `frsize` are locals; at and above it sit the saved return
    address and the argument area, which are not stack locals.

    Returns (locals, unnamed_slot_count): the second number counts the slots IDA
    guessed on its own, i.e. the ones the PDB did not describe.
    """
    locals_out = []
    unnamed = 0
    frame = pfn.get_frame_object()
    if frame is None:
        return locals_out, unnamed
    for member in frame.iter_udt():
        name = str(member.name)
        if name in ("__return_address",) or name.startswith("<arguments_"):
            continue
        offset = int(member.offset) // 8
        if offset >= int(pfn.frsize):
            continue
        if is_auto_name(name):
            # IDA's own guess for an unnamed slot: the PDB has no record for it.
            unnamed += 1
            continue
        mtype = member.type
        entry = {
            "name": name,
            "stkoff": offset,
            "type": type_name(mtype),
        }
        entry.update(describe_type(mtype))
        fields = drop_contained(member_fields(mtype))
        entry["fields"] = fields
        # The layout as the type declares it (no wrapper or nested-struct flattening). Scoring uses
        # `fields`; `validate.py` checks this one against the source.
        entry["fields_declared"] = drop_contained(member_fields(mtype, flatten=False))
        if mtype.is_union():
            # A union has no single layout: its members overlap, so `drop_contained` would collapse
            # them to the widest one and the scorer would compare against a lie. Keep the declared
            # members for validation and report the union as opaque for scoring.
            entry["fields"] = []
            entry["fields_declared"] = member_fields(mtype, flatten=False)
        # `std::array<T,N>` is a struct wrapping a single array member that covers the whole object:
        # for scoring it is an array, and its element layout (when the element is a UDT) is what a
        # recovered array-of-struct has to match.
        if (not entry.get("is_array") and len(fields) == 1 and fields[0].get("is_array")
                and fields[0]["offset"] == 0 and fields[0]["size"] == entry["size"]):
            entry["is_array"] = True
            entry["elem_size"] = int(fields[0].get("elem_size", 0) or 0)
            entry["elem_count"] = int(fields[0].get("elem_count", 0) or 0)
            entry["elem_type"] = fields[0].get("elem_type", "")
            entry["elem_fields"] = fields[0].get("elem_fields", [])
            entry["fields"] = []
        locals_out.append(entry)
    locals_out.sort(key=lambda e: e["stkoff"])
    return locals_out, unnamed


def hexrays_locals(ea):
    """The decompiler's stack-located lvars, for cross-checking only."""
    out = []
    try:
        cfunc = ida_hexrays.decompile(ea)
    except Exception:
        return out
    for lvar in cfunc.get_lvars():
        location = lvar.location
        if not location.is_stkoff():
            continue
        out.append({
            "name": lvar.name,
            "stkoff": int(location.stkoff()),
            "size": int(lvar.width),
            "type": type_name(lvar.tif),
        })
    out.sort(key=lambda e: e["stkoff"])
    return out


def main():
    out_path = os.environ.get("TREXIDA_GT_OUT", "")
    if not out_path:
        fail("TREXIDA_GT_OUT is not set")
        return

    focus_pattern = os.environ.get("TREXIDA_GT_FOCUS", "")
    focus = re.compile(focus_pattern) if focus_pattern else None

    ida_auto.auto_wait()

    binary = idc.get_input_file_path()
    pdb_path = os.environ.get("TREXIDA_GT_PDB", "")
    if not pdb_path:
        candidate = os.path.splitext(binary)[0] + ".pdb"
        pdb_path = candidate if os.path.exists(candidate) else ""
    # Record the paths relative to the corpus directory, so the dump is the same
    # whoever runs it.
    binary = _relative(binary)
    pdb_path = _relative(pdb_path)

    functions = []
    framed = 0
    with_pdb_locals = 0
    partial_functions = []
    for ea in idautils.Functions():
        pfn = ida_funcs.get_func(ea)
        if pfn is None:
            continue
        name = idc.get_func_name(ea)
        has_frame = int(pfn.frsize) > 0
        if has_frame:
            framed += 1
        locals_out, unnamed = frame_locals(pfn)
        if locals_out:
            with_pdb_locals += 1
        # The compiler's local-variable information is missing for this function when
        # the PDB names none of its locals: the compiler promoted them to registers
        # (the usual /O2 outcome) or never emitted a record for them. The ground truth
        # for such a function cannot be scored against.
        partial = not locals_out
        if partial:
            partial_functions.append(name)
        functions.append({
            "ea": int(ea),
            "name": name,
            "frsize": int(pfn.frsize),
            "has_pdb_locals": bool(locals_out),
            "ground_truth_partial": partial,
            "unnamed_frame_slots": unnamed,
            "lvars": locals_out,
            "hexrays_lvars": hexrays_locals(ea),
        })

    # The binary's ground truth is partial when one of the focused functions (the
    # corpus' own functions) has frame slots the PDB did not name. Without a focus
    # pattern every function counts, CRT included.
    if focus is not None:
        judged = [f for f in functions if focus.search(f["name"])]
    else:
        judged = functions
    partial = any(f["ground_truth_partial"] for f in judged)

    payload = {
        "binary": binary,
        "pdb": pdb_path,
        "ground_truth_partial": partial,
        "stats": {
            "functions": len(functions),
            "functions_with_frame": framed,
            "functions_with_pdb_locals": with_pdb_locals,
            "functions_partial": len(partial_functions),
        },
        "functions": functions,
    }
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)

    sys.stderr.write(
        "groundtruth: %d function(s), %d with frame, %d with PDB locals, "
        "%d partial -> %s%s\n"
        % (len(functions), framed, with_pdb_locals, len(partial_functions), out_path,
           " [PARTIAL]" if partial else "")
    )
    idc.qexit(0)


try:
    main()
except Exception as exc:  # IDA scripts must not leave a half-written database behind.
    try:
        out_path = os.environ.get("TREXIDA_GT_OUT", "")
        if out_path:
            with open(out_path, "w", encoding="utf-8") as handle:
                json.dump({"binary": "", "ground_truth_partial": True, "functions": []}, handle)
    except Exception:
        pass
    sys.stderr.write("groundtruth: %s\n" % exc)
    idc.qexit(1)
