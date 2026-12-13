"""Score recovered stack aggregates against compiler ground truth.

    python tests/bench/stack_score.py <groundtruth.json> <binary.trex.stack.tsv> [--json out.json]

Ground truth is the JSON written by `tests/bench/stackagg/groundtruth.py` (PDB-derived lvars with
their field layouts). Predictions are the `.trex.stack.tsv` the plugin writes.

The scoring unit follows SURE '25: a variable is a unique offset in a function's stack frame, so a
prediction matches a ground-truth lvar when their byte ranges overlap by at least half of their
union. Field precision/recall is computed over `(offset, size)` pairs of value members; for an
array both sides are compared in element coordinates.

Reported metrics:
  region_recall      ground-truth aggregates that got a prediction
  field_precision    predicted value fields that exist in the ground truth
  field_recall       ground-truth fields a prediction covers
  fake_fields        predicted value fields with no ground-truth counterpart (the defect the
                     greedy split rule has: it turns the tail of a wide access into a field)
  elem_exact         arrays whose element size matches
  count_exact        arrays whose element count matches exactly
  count_within_2     arrays whose element count is off by at most two
  false_positives    predictions that match no ground-truth aggregate
"""

import argparse
import csv
import json
import os
import sys
from collections import defaultdict


def parse_fields(text):
    """`0:4:val;4:4:pad` -> [(offset, size, is_padding)]."""
    out = []
    for part in (text or "").split(";"):
        part = part.strip()
        if not part:
            continue
        bits = part.split(":")
        if len(bits) < 3:
            continue
        try:
            out.append((int(bits[0]), int(bits[1]), bits[2] == "pad"))
        except ValueError:
            continue
    return out


def load_predictions(path):
    rows = []
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            try:
                base = int(row["base"])
                size = int(row["size"])
            except (KeyError, ValueError):
                continue
            rows.append({
                "func_ea": row.get("func_ea", "").upper(),
                "func": row.get("func", ""),
                "base": base,
                "size": size,
                "type_size": int(row.get("type_size") or size),
                "hypothesis": row.get("hypothesis", ""),
                "elem_size": int(row.get("elem_size") or 0),
                "elem_count": int(row.get("elem_count") or 0),
                "approx": row.get("approx", "0") == "1",
                "speculative": row.get("speculative", "0") == "1",
                "fields": parse_fields(row.get("fields", "")),
            })
    return rows


def load_truth(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    by_func = defaultdict(list)
    for fn in data.get("functions", []):
        raw_ea = fn.get("ea", "")
        if isinstance(raw_ea, int):
            ea = "%X" % raw_ea
        else:
            ea = str(raw_ea).upper()
            if ea.startswith("0X"):
                ea = ea[2:]
        for lv in fn.get("lvars", []):
            fields = []
            for fld in lv.get("fields", []) or []:
                try:
                    fields.append((int(fld["offset"]), int(fld["size"]), False))
                except (KeyError, ValueError, TypeError):
                    continue
            by_func[ea].append({
                "_func": fn.get("name", ""),
                "name": lv.get("name", ""),
                "stkoff": int(lv.get("stkoff", 0)),
                "size": int(lv.get("size", 0)),
                "is_array": bool(lv.get("is_array", False)),
                "elem_size": int(lv.get("elem_size", 0) or 0),
                "elem_count": int(lv.get("elem_count", 0) or 0),
                "fields": fields,
            })
    return by_func


def iou(a0, a1, b0, b1):
    lo = max(a0, b0)
    hi = min(a1, b1)
    if hi <= lo:
        return 0.0
    inter = hi - lo
    union = max(a1, b1) - min(a0, b0)
    return inter / union if union > 0 else 0.0


def is_aggregate(lv):
    """A ground-truth lvar the pass is expected to recover as an aggregate."""
    return lv["is_array"] or len([f for f in lv["fields"] if not f[2]]) >= 2


def is_flattened(lv):
    """A ground-truth aggregate whose member list could not be extracted.

    The dumper records one field covering the whole object (this is what happens to an STL type
    whose UDT members the PDB path does not hand over). Such an lvar cannot be scored field by
    field, so it is counted separately instead of being silently dropped.
    """
    fields = [f for f in lv["fields"] if not f[2]]
    return (not lv["is_array"] and len(fields) == 1 and fields[0][0] == 0
            and fields[0][1] == lv["size"] and lv["size"] > 8)


def value_fields(fields):
    return [(off, sz) for (off, sz, pad) in fields if not pad]


def load_frame_accesses(path):
    """`<binary>.trex.frame.tsv` -> {func_ea: [(start, end, kind, stride)]}."""
    by_func = defaultdict(list)
    if not path or not os.path.exists(path):
        return by_func
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            try:
                base = int(row["base"])
                field = int(row["field"])
                size = int(row["size"])
            except (KeyError, ValueError):
                continue
            start = base + field
            by_func[row.get("func_ea", "").upper()].append(
                (start, start + max(size, 1), row.get("kind", ""), int(row.get("stride") or 0)))
    return by_func


def is_observable(lv, accesses):
    """Does the function give the pass anything to work with for this lvar?

    Mirrors the pass's own gate: at least two distinct field offsets, or a stride-bearing access,
    or a bulk copy. A struct that is only zero-initialised and passed by address has none of those
    and is not recoverable intra-procedurally, whatever the debug info says.
    """
    g0, g1 = lv["stkoff"], lv["stkoff"] + max(lv["size"], 1)
    offsets = set()
    for (s, e, kind, stride) in accesses:
        if s < g1 and g0 < e:
            if stride > 0 or kind.startswith("bulk"):
                return True
            offsets.add(s - g0)
    return len(offsets) >= 2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("groundtruth")
    ap.add_argument("predictions")
    ap.add_argument("--json", default=None)
    ap.add_argument("--func-prefix", default="",
                    help="only score functions whose name starts with this prefix "
                         "(the corpus cases are named case_*; the CRT is not a fair target)")
    ap.add_argument("--frame", default=None,
                    help="`<binary>.trex.frame.tsv`; enables the observable-only recall")
    args = ap.parse_args()

    truth = load_truth(args.groundtruth)
    preds = load_predictions(args.predictions)
    frames = load_frame_accesses(args.frame)

    if args.func_prefix:
        truth = {ea: lvs for ea, lvs in truth.items() if any(
            lv.get("_func", "").startswith(args.func_prefix) for lv in lvs)}
        preds = [p for p in preds if p["func"].startswith(args.func_prefix)]

    preds_by_func = defaultdict(list)
    for p in preds:
        preds_by_func[p["func_ea"]].append(p)

    stats = {
        "gt_aggregates": 0,
        "gt_observable": 0,
        "matched": 0,
        "matched_observable": 0,
        "pred_fields": 0,
        "pred_fields_correct": 0,
        "gt_fields": 0,
        "gt_fields_covered": 0,
        "fake_fields": 0,
        "size_exact": 0,
        "gt_flattened": 0,
        "gt_arrays": 0,
        "elem_exact": 0,
        "count_exact": 0,
        "count_within_2": 0,
        "false_positives": 0,
        "unmatched_gt": [],
    }

    used = set()
    for ea, lvars in truth.items():
        candidates = preds_by_func.get(ea, [])
        for lv in lvars:
            if is_flattened(lv):
                stats["gt_flattened"] += 1
                continue
            if not is_aggregate(lv):
                continue
            stats["gt_aggregates"] += 1
            observable = is_observable(lv, frames.get(ea, []))
            if observable:
                stats["gt_observable"] += 1
            g0, g1 = lv["stkoff"], lv["stkoff"] + max(lv["size"], 1)

            best = None
            best_iou = 0.0
            for idx, p in enumerate(candidates):
                if (ea, idx) in used:
                    continue
                p0, p1 = p["base"], p["base"] + max(p["size"], 1)
                score = iou(g0, g1, p0, p1)
                if score > best_iou:
                    best_iou = score
                    best = idx
            if best is None or best_iou < 0.5:
                stats["unmatched_gt"].append("%s@%s+%d" % (lv["name"], ea, lv["size"]))
                continue

            used.add((ea, best))
            p = candidates[best]
            stats["matched"] += 1
            if observable:
                stats["matched_observable"] += 1

            gt_fields = set(value_fields(lv["fields"]))
            pred_fields = set(value_fields(p["fields"]))
            # The dumper records no member list for an array (only its element type and count), so
            # field precision/recall is undefined there.
            if not (lv["is_array"] and not gt_fields):
                stats["pred_fields"] += len(pred_fields)
                stats["gt_fields"] += len(gt_fields)
                correct = pred_fields & gt_fields
                stats["pred_fields_correct"] += len(correct)
                stats["gt_fields_covered"] += len(correct)
                stats["fake_fields"] += len(pred_fields - gt_fields)

            if lv["is_array"]:
                stats["gt_arrays"] += 1
                if p["elem_size"] == lv["elem_size"]:
                    stats["elem_exact"] += 1
                if lv["elem_count"] > 0 and p["elem_count"] == lv["elem_count"]:
                    stats["count_exact"] += 1
                if lv["elem_count"] > 0 and abs(p["elem_count"] - lv["elem_count"]) <= 2:
                    stats["count_within_2"] += 1

            if p.get("type_size", p["size"]) == lv["size"]:
                stats["size_exact"] += 1

    for ea, candidates in preds_by_func.items():
        for idx, _ in enumerate(candidates):
            if (ea, idx) not in used:
                stats["false_positives"] += 1

    def ratio(a, b):
        return (a / b) if b else 0.0

    summary = {
        "gt_aggregates": stats["gt_aggregates"],
        "gt_observable": stats["gt_observable"],
        "matched": stats["matched"],
        "matched_observable": stats["matched_observable"],
        "region_recall": round(ratio(stats["matched"], stats["gt_aggregates"]), 4),
        "region_recall_observable": round(
            ratio(stats["matched_observable"], stats["gt_observable"]), 4),
        "field_precision": round(ratio(stats["pred_fields_correct"], stats["pred_fields"]), 4),
        "field_recall": round(ratio(stats["gt_fields_covered"], stats["gt_fields"]), 4),
        "fake_fields": stats["fake_fields"],
        "size_exact": stats["size_exact"],
        "gt_flattened": stats["gt_flattened"],
        "gt_arrays": stats["gt_arrays"],
        "elem_exact": stats["elem_exact"],
        "count_exact": stats["count_exact"],
        "count_within_2": stats["count_within_2"],
        "false_positives": stats["false_positives"],
        "unmatched_gt": stats["unmatched_gt"][:20],
    }

    print(json.dumps(summary, indent=2))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
