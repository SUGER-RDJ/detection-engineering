"""Replay the KMS study through pySigma and SigmaHQ/json_matcher. See EXPERIMENT.md."""
import csv
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

HERE = Path(__file__).resolve().parent
RULE = HERE.parents[2] / "rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion.yml"


def expressions():
    from sigma.backends.golangexpr import GolangExprBackend
    from sigma.collection import SigmaCollection

    # C always uses the actual file. Remove entire selections for the controls.
    source = RULE.read_text()
    for name, selections in {
        "base": ["selection_request"],
        "A": ["selection_request", "selection_no_error"],
        "B": ["selection_request", "selection_state"],
        "C": None,
    }.items():
        rule = source
        if selections:
            doc = yaml.safe_load(source)
            doc["detection"] = {k: doc["detection"][k] for k in selections}
            doc["detection"]["condition"] = " and ".join(selections)
            rule = yaml.safe_dump(doc)
        query, = GolangExprBackend().convert(SigmaCollection.from_yaml(rule))
        yield name, query


def probes(events):
    # Perturb copies of local simulations. Original labels describe the source call.
    denied, accepted = events["TC18"], events["TC21"]
    no_code = {k: v for k, v in denied.items() if k != "errorCode"}
    stale = {"responseElements": {"keyState": "PendingDeletion"}}
    response = accepted["responseElements"]
    return {
        "P01": ("TC18", no_code),
        "P02": ("TC18", dict(no_code, errorMessage="Example denial")),
        "P03": ("TC18", denied | stale),
        "P04": ("TC18", dict(no_code, errorMessage="Example denial") | stale),
        "P05": ("TC21", dict(accepted, responseElements={k: v for k, v in response.items() if k != "keyState"})),
        "P06": ("TC21", dict(accepted, responseElements=None)),
        "P07": ("TC21", dict(accepted, errorCode=None, errorMessage=None)),
        "P08": ("TC21", dict(accepted, errorCode="")),
        "P09": ("TC21", dict(accepted, errorCode="Success")),
        "P10": ("TC21", dict(accepted, errorMessage="")),
    }


def error_field(event, key):
    if key not in event:
        return "<absent>"
    if event[key] is None:
        return "<null>"
    if event[key] == "":
        return "<empty>"
    return event[key] if key == "errorCode" else "<present>"


def load_cases():
    cases = yaml.safe_load((HERE / "test_cases.yml").read_text())["cases"]
    events, rows = {}, []
    for case in cases:
        data = (HERE / case["path"]).read_bytes()
        cid = case["id"]
        if cid in events or hashlib.sha256(data).hexdigest() != case["sha256"]:
            raise ValueError(f"Duplicate ID or digest mismatch: {cid}")
        events[cid] = json.loads(data)
        group = "review" if case["match_count"] is None else "scored"
        rows.append(dict(group=group, id=cid, origin=case["origin"], expected=case["match_count"]))

    labels = {r["id"]: r["expected"] for r in rows}
    for pid, (parent, event) in probes(events).items():
        events[pid] = event
        rows.append(dict(group="probe", id=pid, origin=parent, expected=labels[parent]))

    for row in rows:
        event = events[row["id"]]
        response = event.get("responseElements") or {}
        row.update(api=event["eventName"], state=response.get("keyState", "-"),
                   code=error_field(event, "errorCode"), message=error_field(event, "errorMessage"))

    return events, rows


def run():
    events, rows = load_cases()
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "events.ndjson"
        path.write_text("\n".join(json.dumps(events[r["id"]]) for r in rows))
        for name, query in expressions():
            result = subprocess.run(["json_matcher", "--test-type", "ndjson", "--event",
                                     str(path), "--expr", query], text=True, stdout=subprocess.PIPE, check=True)
            counts = Counter()
            for i, (row, line) in enumerate(zip(rows, result.stdout.splitlines(), strict=True)):
                hit = {f"Line {i}: MATCH": 1, f"Line {i}: NO-MATCH": 0}[line]
                row[name] = hit
                if row["group"] == "scored":
                    counts[("T" if hit == row["expected"] else "F") + ("P" if hit else "N")] += 1
            print(name, *(f"{k}={counts[k]}" for k in ("TP", "FP", "TN", "FN")))

    with (HERE / "results.csv").open("w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    if any(r["C"] != r["expected"] for r in rows if r["group"] == "scored"):
        raise SystemExit("Candidate differs from the scored labels. Inspect results.csv.")


if __name__ == "__main__":
    run()
