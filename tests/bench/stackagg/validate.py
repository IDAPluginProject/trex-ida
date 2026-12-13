"""Validate the dumped ground truth against the C source declarations.

The ground truth comes out of the PDB, so it can only be trusted if it agrees with what
the source says. This script compares the PDB-derived field offsets and sizes with the
layouts the source declares (MSVC x64 rules: natural alignment, tail padding to the
struct's alignment, `#pragma pack` overriding alignment).

    python tests/bench/stackagg/validate.py

Prints one PASS/FAIL line per checked struct and exits non-zero when anything fails.
The expected layouts below are written by hand from the case sources - they are not read
back from the PDB - so a mistake in the dumper shows up as a failure.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(HERE, "results")

# case name -> struct name -> (total size, [(field, offset, size), ...])
# A field with size None is a bitfield: its offset is a bit offset inside the
# allocation unit, which the PDB reports differently, so only the field count and the
# struct size are checked for those.
EXPECTED = {
    "struct_mixed_padding": {
        "Mixed": (24, [("c", 0, 1), ("i", 4, 4), ("d", 8, 8), ("e", 16, 1), ("s", 18, 2)]),
        "Mixed2": (16, [("d", 0, 8), ("c", 8, 1), ("i", 12, 4)]),
    },
    "struct_nested": {
        "Inner": (16, [("a", 0, 4), ("b", 8, 8)]),
        "Nested": (40, [("inner", 0, 16), ("ptr", 16, 8), ("values", 24, 16)]),
        "Outer": (56, [("n", 0, 40), ("tag", 40, 1), ("tail", 48, 8)]),
    },
    "struct_array_member": {
        "Point": (8, [("x", 0, 4), ("y", 4, 4)]),
        "WithArray": (48, [("values", 0, 32), ("d", 32, 8), ("c", 40, 1)]),
        "WithPointers": (36, [("pts", 0, 32), ("count", 32, 4)]),
    },
    "array_of_structs": {
        "Rec": (24, [("id", 0, 4), ("weight", 8, 8), ("tag", 16, 1)]),
    },
    "union_overlap": {
        "Overlap": (16, [("i", 0, 4), ("d", 0, 8), ("buf", 0, 16)]),
        "Holder": (24, [("u", 0, 16), ("tag", 16, 4)]),
    },
    "bitfield_struct": {
        "Flags": (4, [("a", None, None), ("b", None, None),
                      ("c", None, None), ("d", None, None)]),
        "Mixed": (16, [("flag", None, None), ("rest", None, None),
                       ("value", 4, 4), ("d", 8, 8)]),
    },
    "packed_struct": {
        "Packed1": (13, [("c", 0, 1), ("i", 1, 4), ("d", 5, 8)]),
        "Packed2": (6, [("s", 0, 2), ("i", 2, 4)]),
        "Packed3": (3, [("c", 0, 1), ("h", 1, 2)]),
    },
    "linked_nodes": {
        "Node": (16, [("value", 0, 4), ("next", 8, 8)]),
    },
    "array_of_arrays": {
        "Board": (72, [("cells", 0, 64), ("score", 64, 8)]),
    },
    "bulk_copy_init": {
        "Payload": (24, [("a", 0, 4), ("b", 8, 8), ("tag", 16, 1)]),
    },
}


def load_ground_truth(case):
    """The ground truth of one case.

    A case can have several binaries (the /Od one and the /O2 one); the unoptimized
    build carries the compiler's local-variable records, so it is preferred.
    """
    for suffix in ("_od", "_o2", ""):
        path = os.path.join(RESULTS_DIR, case + suffix + ".groundtruth.json")
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as handle:
                return json.load(handle)
    return None


def build_catalog(data):
    """Every struct layout the ground truth knows about, keyed by type name.

    A struct can reach the frame in three ways: as a local of its own, as the
    element of an array local (`Rec recs[5]`), or as a nested member of another
    struct (`Point pts[4]` inside `WithPointers`). All three are collected here so
    the expected layouts can be checked wherever they appear.
    """
    catalog = {}

    def add(name, size, fields):
        if name and name not in catalog:
            catalog[name] = {"size": size, "fields": fields or []}

    for function in data.get("functions", []):
        for lvar in function.get("lvars", []):
            # `fields` is the flattened layout the scorer uses; `fields_declared` is the layout as
            # the type declares it, which is what these expectations were written against.
            declared = lvar.get("fields_declared") or lvar.get("fields")
            add(lvar.get("type"), lvar.get("size"), declared)
            if lvar.get("is_array"):
                add(lvar.get("elem_type"), lvar.get("elem_size"), lvar.get("elem_fields"))
            for field in declared or []:
                add(field.get("type"), field.get("size"), field.get("nested_fields"))
                add(field.get("elem_type"), field.get("elem_size"), field.get("elem_fields"))
    return catalog


def check_case(case, expectations):
    """Check every expected struct of one case. Returns (rows, failures)."""
    data = load_ground_truth(case)
    if data is None:
        return [], ["%s: no ground truth dumped" % case]

    catalog = build_catalog(data)
    rows = []
    failures = []
    for struct_name, (total_size, expected_fields) in expectations.items():
        layout = catalog.get(struct_name)
        if layout is None:
            failures.append("%s/%s: not found in the ground truth" % (case, struct_name))
            rows.append((case, struct_name, "FAIL", "struct not found"))
            continue

        problems = []
        if layout["size"] != total_size:
            problems.append("size %s != %s" % (layout["size"], total_size))

        actual = layout["fields"]
        if len(actual) != len(expected_fields):
            problems.append("%d field(s) != %d" % (len(actual), len(expected_fields)))
        else:
            for (exp_name, exp_offset, exp_size), got in zip(expected_fields, actual):
                if got.get("name") != exp_name:
                    problems.append("field %s != %s" % (got.get("name"), exp_name))
                    continue
                if exp_size is None:
                    continue
                if got.get("offset") != exp_offset:
                    problems.append("%s offset %s != %s"
                                    % (exp_name, got.get("offset"), exp_offset))
                if got.get("size") != exp_size:
                    problems.append("%s size %s != %s"
                                    % (exp_name, got.get("size"), exp_size))

        detail = "; ".join(problems) if problems else "size+offsets match"
        status = "FAIL" if problems else "PASS"
        rows.append((case, struct_name, status, detail))
        if problems:
            failures.append("%s/%s: %s" % (case, struct_name, "; ".join(problems)))
    return rows, failures


def main():
    rows = []
    failures = []
    for case, expectations in EXPECTED.items():
        case_rows, case_failures = check_case(case, expectations)
        rows.extend(case_rows)
        failures.extend(case_failures)

    print("%-24s %-14s %-6s %s" % ("case", "struct", "status", "detail"))
    for case, struct_name, status, detail in rows:
        print("%-24s %-14s %-6s %s" % (case, struct_name, status, detail))

    print("\n%d struct layout(s) checked, %d failure(s)" % (len(rows), len(failures)))
    if failures:
        print("\n".join(failures))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
