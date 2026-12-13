"""Run the plugin over the stack-aggregate corpus and score it.

    python tests/bench/stack_run.py                 # every binary with ground truth
    python tests/bench/stack_run.py --only structs  # substring filter on the case name
    python tests/bench/stack_run.py --greedy        # the greedy split rule instead of the DP
    python tests/bench/stack_run.py --no-run        # rescore existing artifacts

The corpus and its ground truth come from `tests/bench/stackagg/` (built by its own `build.bat` and
`groundtruth.py`). This script only drives IDA with the *current* plugin build and scores the
result, so it can be re-run after every change to the analysis.
"""

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
CORPUS = os.path.join(REPO, "tests", "bench", "stackagg")
BUILD = os.path.join(CORPUS, "build")
TRUTH = os.path.join(CORPUS, "results")
OUT = os.path.join(REPO, "tests", "bench", "stack_results")
DLL = os.path.join(REPO, "build-msvc", "trexida.dll")
IDA = os.environ.get("IDADIR", r"D:\tools\IDA 9.5")
IDAT = os.path.join(IDA, "idat.exe")
DRIVE = os.path.join(REPO, "tests", "e2e", "drive.py")


def run_case(name, binary, idausr, greedy, zero_write=False, names_from=None):
    out_dir = os.path.join(OUT, name)
    os.makedirs(out_dir, exist_ok=True)
    work = os.path.join(out_dir, os.path.basename(binary))
    if not os.path.exists(work):
        shutil.copy2(binary, work)
    for suffix in (".i64", ".id0", ".id1", ".id2", ".nam", ".til"):
        stale = work + suffix
        if os.path.exists(stale):
            try:
                os.remove(stale)
            except OSError:
                pass

    env = dict(os.environ)
    env["IDAUSR"] = idausr
    env["TREXIDA_OUTPUT_DIR"] = out_dir
    env["TREXIDA_OP"] = "2"
    env["TREXIDA_STACK_AGGREGATES"] = "1"
    env["TREXIDA_STACK_GREEDY_LAYOUT"] = "1" if greedy else "0"
    env["TREXIDA_STACK_ZERO_WRITE_PADDING"] = "1" if zero_write else "0"
    if names_from:
        # Symbols only: the standard-library prior keys on the callee's mangled name.
        env["TREXIDA_NAMES_FROM"] = names_from
    log = os.path.join(out_dir, "ida.log")
    subprocess.run([IDAT, "-A", "-L" + log, "-S" + DRIVE, work],
                   env=env, cwd=out_dir, capture_output=True, text=True)
    return out_dir, os.path.basename(work)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--func-prefix", default="case_",
                    help="only score functions with this name prefix (default: the corpus cases)")
    ap.add_argument("--greedy", action="store_true")
    ap.add_argument("--zero-write", action="store_true",
                    help="treat a zero-write-only field as padding (TREXIDA_STACK_ZERO_WRITE_PADDING)")
    ap.add_argument("--no-run", action="store_true")
    ap.add_argument("--names", action="store_true",
                    help="give the analysis the ground truth's function names (symbols, no types); "
                         "required for the standard-library prior")
    args = ap.parse_args()

    idausr = os.path.join(OUT, "_idausr")
    os.makedirs(os.path.join(idausr, "plugins"), exist_ok=True)
    if not args.no_run and os.path.exists(DLL):
        shutil.copy2(DLL, os.path.join(idausr, "plugins", "trexida.dll"))

    cases = []
    for binary in sorted(glob.glob(os.path.join(BUILD, "*.exe"))):
        name = os.path.splitext(os.path.basename(binary))[0]
        if args.only and args.only not in name:
            continue
        truth = os.path.join(TRUTH, name + ".groundtruth.json")
        if not os.path.exists(truth):
            continue
        cases.append((name, binary, truth))

    if not cases:
        print("no corpus binaries with ground truth under %s" % BUILD)
        return 1

    results = {}
    for name, binary, truth in cases:
        if args.no_run:
            out_dir = os.path.join(OUT, name)
            work = os.path.basename(binary)
        else:
            out_dir, work = run_case(name, binary, idausr, args.greedy, args.zero_write,
                                     truth if args.names else None)
        tsv = os.path.join(out_dir, work + ".trex.stack.tsv")
        if not os.path.exists(tsv):
            print("%-28s no stack report" % name)
            continue
        frame_tsv = os.path.join(out_dir, work + ".trex.frame.tsv")
        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "stack_score.py"), truth, tsv,
             "--func-prefix", args.func_prefix, "--frame", frame_tsv],
            capture_output=True, text=True)
        if proc.returncode != 0:
            print("%-28s scoring failed: %s" % (name, proc.stderr.strip()[:200]))
            continue
        results[name] = json.loads(proc.stdout)

    header = "%-28s %6s %6s %6s %6s %8s %8s %8s %6s %6s %6s %6s" % (
        "case", "gt", "obs", "match", "m_obs", "f_prec", "f_rec", "fake", "elem", "cnt", "size", "fp")
    print(header)
    print("-" * len(header))
    totals = {"gt_aggregates": 0, "gt_observable": 0, "matched": 0, "matched_observable": 0,
              "pred_fields": 0, "fake_fields": 0, "size_exact": 0,
              "gt_arrays": 0, "elem_exact": 0, "count_exact": 0, "false_positives": 0}
    for name, r in results.items():
        print("%-28s %6d %6d %6d %6d %8.2f %8.2f %8d %6d %6d %6d %6d" % (
            name, r["gt_aggregates"], r.get("gt_observable", 0), r["matched"],
            r.get("matched_observable", 0), r["field_precision"], r["field_recall"],
            r["fake_fields"], r["elem_exact"], r["count_exact"], r.get("size_exact", 0),
            r["false_positives"]))
        totals["gt_aggregates"] += r["gt_aggregates"]
        totals["gt_observable"] += r.get("gt_observable", 0)
        totals["matched"] += r["matched"]
        totals["matched_observable"] += r.get("matched_observable", 0)
        totals["fake_fields"] += r["fake_fields"]
        totals["size_exact"] += r.get("size_exact", 0)
        totals["gt_arrays"] += r["gt_arrays"]
        totals["elem_exact"] += r["elem_exact"]
        totals["count_exact"] += r["count_exact"]
        totals["false_positives"] += r["false_positives"]

    print("-" * len(header))
    print("%-28s %6d %6d %6d %6d %8s %8s %8d %6d %6d %6d %6d" % (
        "TOTAL", totals["gt_aggregates"], totals["gt_observable"], totals["matched"],
        totals["matched_observable"], "", "", totals["fake_fields"],
        totals["elem_exact"], totals["count_exact"], totals["size_exact"],
        totals["false_positives"]))

    suffix = ""
    if args.greedy:
        suffix = "_greedy"
    elif args.zero_write:
        suffix = "_zerowrite"
    elif args.names:
        suffix = "_names"
    out_json = os.path.join(OUT, "summary%s.json" % suffix)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump({"cases": results, "totals": totals}, f, indent=2)
    print("\nwrote %s" % out_json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
