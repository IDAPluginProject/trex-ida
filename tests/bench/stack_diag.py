"""Dump ground truth, predictions and raw frame evidence for one corpus case.

    python tests/bench/stack_diag.py <case-name> [--func-prefix case_]

Reads `tests/bench/stackagg/results/<case>.groundtruth.json` and the artifacts the last
`stack_run.py` produced under `tests/bench/stack_results/<case>/`.
"""

import argparse
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TRUTH = os.path.join(REPO, "tests", "bench", "stackagg", "results")
OUT = os.path.join(REPO, "tests", "bench", "stack_results")


def read_tsv(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("case")
    ap.add_argument("--func-prefix", default="case_")
    args = ap.parse_args()

    truth_path = os.path.join(TRUTH, args.case + ".groundtruth.json")
    if not os.path.exists(truth_path):
        print("no ground truth at %s" % truth_path)
        return 1
    with open(truth_path, "r", encoding="utf-8") as f:
        truth = json.load(f)

    out_dir = os.path.join(OUT, args.case)
    preds = read_tsv(os.path.join(out_dir, args.case + ".exe.trex.stack.tsv"))
    frames = read_tsv(os.path.join(out_dir, args.case + ".exe.trex.frame.tsv"))

    preds_by_ea = {}
    for p in preds:
        preds_by_ea.setdefault(p["func_ea"].upper(), []).append(p)
    frames_by_ea = {}
    for a in frames:
        frames_by_ea.setdefault(a["func_ea"].upper(), []).append(a)

    for fn in truth.get("functions", []):
        name = fn.get("name", "")
        if args.func_prefix and not name.startswith(args.func_prefix):
            continue
        ea = ("%X" % fn["ea"]).upper()
        print("=== %s @ %s ===" % (name, ea))
        for lv in fn.get("lvars", []):
            print("  GT  %-14s stkoff=%-6s size=%-4s array=%s elem=%s cnt=%s fields=%s" % (
                lv.get("name"), lv.get("stkoff"), lv.get("size"), lv.get("is_array"),
                lv.get("elem_size"), lv.get("elem_count"),
                [(f["offset"], f["size"]) for f in lv.get("fields", [])]))
        for p in preds_by_ea.get(ea, []):
            print("  PRED base=%s size=%s %s elem=%s cnt=%s conf=%s fields=%s" % (
                p["base"], p["size"], p["hypothesis"], p["elem_size"], p["elem_count"],
                p["confidence"], p["fields"]))
        for a in frames_by_ea.get(ea, []):
            print("  ACC  base=%s field=%s size=%s %s stride=%s idx=%s has_idx=%s bound=%s lvar=%s" % (
                a["base"], a["field"], a["size"], a["kind"], a["stride"], a["index_const"],
                a["has_index"], a["index_bound"], a["lvar_idx"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
