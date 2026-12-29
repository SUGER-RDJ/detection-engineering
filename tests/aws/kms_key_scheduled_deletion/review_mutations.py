"""Run the PR evidence checks. See review/README.md for the optional source files."""
import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
from sigma.collection import SigmaCollection
from sigma.backends.golangexpr import GolangExprBackend
from compare import RULE, load_cases, expressions

events, rows = load_cases()
labels = {r["id"]: r["expected"] for r in rows if r["group"] == "scored"}
groups = dict.fromkeys(labels, "scored")
ok = events["TC21"]
for i, change in enumerate([
    {"eventSource": "example.invalid"},
    {"eventName": "CancelKeyDeletion"},
    {"responseElements": None},
    {"responseElements": {"keyState": "Enabled"}},
    {"errorCode": "AccessDenied"},
    {"errorMessage": "Example denial"},
], 1):
    events[f"R{i}"] = dict(ok, **change)
    labels[f"R{i}"] = 0
    groups[f"R{i}"] = "control"

# Keep challenge inputs separate. No vendor label is used as live ground truth.
if len(sys.argv) > 1:
    folder = Path(sys.argv[1])
    for filename, digest in {
        "aws-2020.md": "51f0b864a3157777080ea6bc5a48288d7087d4dfa93db53925248cc9d50f5a85",
        "pt-denied.json": "cac886ad66de64276ac23b05a8ad9ea144acf5627f6d323e53e7f23cd09281de",
        "pt-positive.json": "4f7014b0a55e7acfc0468685bb6dc75919a6999742e172ae951b769e1a2504a9",
    }.items():
        if hashlib.sha256((folder / filename).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Unexpected revision of {filename}")
    events["E01"] = json.loads((folder / "aws-2020.md").read_text().split("```")[1])
    events["E02"] = json.loads((folder / "pt-denied.json").read_text())["detail"]
    events["E03"] = json.loads((folder / "pt-positive.json").read_text())["detail"]
    labels.update(E01=1, E02=0, E03=None)
    groups.update(E01="historical", E02="external", E03="unresolved")


def variants():
    compiled = dict(expressions())
    yield "request_only", compiled["base"]
    yield "V1", compiled["C"]
    for name in ("eventSource", "eventName", "state", "Enabled", "errorCode",
                 "errorMessage", "both_errors", "single_only", "replica_only"):
        doc = yaml.safe_load(RULE.read_text())
        d = doc["detection"]
        states = d["selection_state"]["responseElements.keyState"]
        if name in ("eventSource", "eventName"):
            del d["selection_request"][name]
        elif name in ("errorCode", "errorMessage"):
            del d["selection_no_error"][name]
        elif name in ("state", "both_errors"):
            key = "selection_state" if name == "state" else "selection_no_error"
            del d[key]
            d["condition"] = d["condition"].replace(" and " + key, "")
        elif name == "Enabled":
            states.append(name)
        else:
            d["selection_state"]["responseElements.keyState"] = states[int(name == "replica_only")]
        expr, = GolangExprBackend().convert(SigmaCollection.from_yaml(yaml.safe_dump(doc)))
        yield name, expr


results = {cid: dict(group=groups[cid], id=cid, expected=label) for cid, label in labels.items()}
with TemporaryDirectory() as tmp:
    path = Path(tmp) / "audit.ndjson"
    path.write_text("\n".join(json.dumps(events[c]) for c in labels))
    for name, expr in variants():
        out = subprocess.check_output(["json_matcher", "--event", str(path),
            "--test-type", "ndjson", "--expr", expr], text=True)
        missed = []
        for i, (cid, line) in enumerate(zip(labels, out.splitlines(), strict=True)):
            hit = {f"Line {i}: MATCH": 1, f"Line {i}: NO-MATCH": 0}[line]
            results[cid][name] = hit
            if groups[cid] in ("scored", "control") and hit != labels[cid]:
                missed.append(cid)
        print(name, missed, file=sys.stderr)
        if (name == "V1") != (not missed):
            raise SystemExit("Unexpected pass or failure")

writer = csv.DictWriter(sys.stdout, fieldnames=list(results["TC01"]), lineterminator="\n")
writer.writeheader()
writer.writerows(results.values())
