"""Run the stack-aggregate benchmark: build, dump ground truth, run the plugin.

    python tests/bench/stackagg/run.py              # build, then run everything
    python tests/bench/stackagg/run.py --no-build   # reuse the binaries in build/

For every binary in build/ the runner does two IDA sessions:

1. Ground truth. The binary is loaded *with* its PDB, so IDA's PDB plugin turns the
   compiler's local-variable records into IDA frame members: source-level names, exact
   stack offsets and exact types. `groundtruth.py` dumps that to
   results/<binary>.groundtruth.json.

2. Analysis. The binary is loaded *without* the PDB (`-Opdb:off`), so the plugin sees
   the same bytes a user would: no type information, no local names. The plugin's
   "reconstruct types for all functions" action runs and its artifacts land in
   results/<binary>/.

Both sessions use their own database file, so the ground truth never leaks into the
analysis run.

Environment:
    IDADIR   IDA installation (default: D:\\tools\\IDA 9.5)
"""

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
BUILD_DIR = os.path.join(HERE, "build")
RESULTS_DIR = os.path.join(HERE, "results")

IDA = os.environ.get("IDADIR", r"D:\tools\IDA 9.5")
IDAT = os.path.join(IDA, "idat.exe")
PYTHON = sys.executable


def log(message):
    print("[stackagg] %s" % message, flush=True)


def run(cmd, cwd=None, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)


def build():
    bat = os.path.join(HERE, "build.bat")
    log("building the corpus")
    result = run(["cmd", "/c", bat], cwd=HERE)
    if result.returncode != 0:
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        sys.exit("build.bat failed")
    log("build done")


def binaries():
    found = sorted(glob.glob(os.path.join(BUILD_DIR, "*.exe")))
    if not found:
        sys.exit("no binaries in %s; run without --no-build" % BUILD_DIR)
    return found


def ground_truth(binary, out_json):
    """Dump the compiler ground truth of one binary (PDB loaded)."""
    stem = os.path.splitext(os.path.basename(binary))[0]
    workdir = tempfile.mkdtemp(prefix="trexida-gt-")
    env = dict(os.environ)
    env["TREXIDA_GT_OUT"] = out_json
    env["TREXIDA_GT_PDB"] = os.path.splitext(binary)[0] + ".pdb"
    # Only the corpus' own functions decide whether the binary's ground truth is
    # partial: the CRT's functions lose their local-variable records under /O2 too,
    # and that says nothing about the cases.
    env["TREXIDA_GT_FOCUS"] = "^case_"
    log_path = os.path.join(RESULTS_DIR, stem + ".groundtruth.log")
    try:
        result = run(
            [IDAT, "-A", "-L" + log_path,
             "-S" + os.path.join(HERE, "groundtruth.py"),
             "-o" + os.path.join(workdir, stem + ".i64"),
             binary],
            cwd=workdir, env=env,
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    if not os.path.exists(out_json):
        sys.stderr.write(open(log_path, errors="replace").read()[-4000:])
        sys.exit("ground truth dump failed for %s" % binary)
    partial = False
    with open(out_json, "r", encoding="utf-8") as handle:
        try:
            partial = bool(json.load(handle).get("ground_truth_partial"))
        except Exception:
            pass
    return partial


def plugin_run(binary, out_dir):
    """Run the plugin on one binary (PDB disabled) and collect its artifacts."""
    stem = os.path.splitext(os.path.basename(binary))[0]
    os.makedirs(out_dir, exist_ok=True)
    env = dict(os.environ)
    env["TREXIDA_OUTPUT_DIR"] = out_dir
    env["TREXIDA_OP"] = "2"
    log_path = os.path.join(out_dir, stem + ".ida.log")
    result = run(
        [IDAT, "-A", "-L" + log_path, "-Opdb:off",
         "-S" + os.path.join(HERE, "drive.py"),
         "-o" + os.path.join(out_dir, stem + ".i64"),
         binary],
        cwd=out_dir, env=env,
    )
    artifacts = sorted(
        os.path.join(out_dir, name)
        for name in os.listdir(out_dir)
        if ".trex." in name
    )
    return artifacts, log_path


def summarize(binary, partial, artifacts, log_path):
    """One row of the summary table."""
    stack_aggregates = 0
    if os.path.exists(log_path):
        text = open(log_path, errors="replace").read()
        match = re.search(r"stack aggregates: (\d+) aggregate", text)
        if match:
            stack_aggregates = int(match.group(1))
    return {
        "binary": os.path.basename(binary),
        "ground_truth_partial": partial,
        "artifacts": [os.path.basename(a) for a in artifacts],
        "plugin_stack_aggregates": stack_aggregates,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-build", action="store_true",
                    help="reuse the binaries already in build/")
    ap.add_argument("--no-validate", action="store_true",
                    help="skip the ground-truth-vs-source validation table")
    args = ap.parse_args()

    if not os.path.exists(IDAT):
        sys.exit("idat.exe not found under IDADIR=%s" % IDA)

    if not args.no_build:
        build()
    os.makedirs(RESULTS_DIR, exist_ok=True)

    rows = []
    started = time.time()
    for binary in binaries():
        stem = os.path.splitext(os.path.basename(binary))[0]
        out_json = os.path.join(RESULTS_DIR, stem + ".groundtruth.json")
        out_dir = os.path.join(RESULTS_DIR, stem)
        log("%s: dumping ground truth" % stem)
        partial = ground_truth(binary, out_json)
        log("%s: running the plugin" % stem)
        artifacts, log_path = plugin_run(binary, out_dir)
        row = summarize(binary, partial, artifacts, log_path)
        rows.append(row)
        log("%s: %d artifact(s)%s" % (
            stem, len(artifacts),
            " [ground truth partial]" if partial else ""))

    summary_path = os.path.join(RESULTS_DIR, "summary.json")
    with open(summary_path, "w", encoding="utf-8") as handle:
        json.dump(rows, handle, indent=2)

    print()
    print("%-34s %-18s %-8s %s" % ("binary", "ground truth", "aggr", "artifacts"))
    for row in rows:
        print("%-34s %-18s %-8d %s" % (
            row["binary"],
            "partial" if row["ground_truth_partial"] else "complete",
            row["plugin_stack_aggregates"],
            ", ".join(row["artifacts"]) or "-"))
    print("\n%d binary/binaries in %.1fs; summary in %s"
          % (len(rows), time.time() - started, summary_path))

    if not args.no_validate:
        print()
        result = run([PYTHON, os.path.join(HERE, "validate.py")], cwd=HERE)
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        if result.returncode != 0:
            sys.exit("ground truth validation failed")


if __name__ == "__main__":
    main()
