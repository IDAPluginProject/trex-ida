"""Trigger a trexida run inside IDA and exit.

Used by tests/bench/stackagg/run.py:
    idat64.exe -A -L<log> -S"drive.py" <target>
The operation is chosen with $TREXIDA_OP (an integer run() argument);
defaults to 2 = "reconstruct types for all functions".

$TREXIDA_NAMES_FROM points at a ground-truth JSON: the *function names* in it are applied to the
database before the run, and nothing else. This models the analyst who has symbols but no types -
which is what the standard-library prior keys on (a mangled name proves which container a call's
`this` argument is). No local variables, no types and no frame information are taken from the file.
"""

import json
import os

import ida_auto
import ida_loader
import ida_name
import idc


def apply_names(path):
    """Apply function names only. Returns how many were applied."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except Exception as exc:  # noqa: BLE001
        print("[trexida-test] could not read %s: %s" % (path, exc))
        return 0
    applied = 0
    for function in data.get("functions", []):
        ea = function.get("ea")
        name = function.get("name")
        if ea is None or not name:
            continue
        try:
            if ida_name.set_name(int(ea), name,
                                 ida_name.SN_FORCE | ida_name.SN_NOWARN):
                applied += 1
        except Exception:  # noqa: BLE001
            continue
    return applied


ida_auto.auto_wait()

names_from = os.environ.get("TREXIDA_NAMES_FROM")
if names_from:
    count = apply_names(names_from)
    print("[trexida-test] applied %d function name(s) from %s" % (count, names_from))

# TREXIDA_OP may be a comma-separated sequence, so several actions can run in one session
# (e.g. "2,4" = reconstruct types for all functions, then apply them to the database).
ops = [int(x) for x in os.environ.get("TREXIDA_OP", "2").split(",") if x.strip()]
for op in ops:
    print("[trexida-test] driving operation %d" % op)
    ok = ida_loader.load_and_run_plugin("trexida", op)
    print("[trexida-test] load_and_run_plugin(%d) -> %s" % (op, ok))

idc.qexit(0)
