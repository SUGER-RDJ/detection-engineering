"""Public KMS evidence replay. Run once per process with a verified input directory."""
import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from compare import HERE, expressions
from compatibility import EVENTS, ROWS, elastic, extra_cases


def add(group, cid, event, expected):
    if cid in EVENTS:
        raise ValueError(cid)
    EVENTS[cid] = event
    ROWS.append(dict(group=group, id=cid, expected=expected))


def public(folder):
    for line in (HERE / "evidence/sources.txt").read_text().splitlines():
        digest, name, _ = line.split()
        if hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest:
            raise ValueError(name)
    extra_cases(folder)  # Freeze the same 57 inputs as the platform experiment.

    def read(name):
        return json.loads((folder / name).read_bytes())

    def blocks(name):
        text = (folder / name).read_text()
        if name == "ct-replicate-key.md":
            # One trailing comma in the pinned documentation example.
            text = text.replace(',\n    },\n    "requestID"', '\n    },\n    "requestID"', 1)
        return [json.loads(b) for b in text.split("```")[1::2]]

    old, = blocks("aws-2020.md")
    add("archive", "E01", old, 1)
    for i, name in enumerate(["ct-replicate-key.md", "ct-synchronize-multi-region-key.md"], 1):
        event, = blocks(name)
        add("aws", f"A0{i}", event, 0)
    for n, count in enumerate([1, 1, 3]):
        if blocks(f"aws-2021-{n}.md") != [EVENTS[f"TC0{i+1}"] for i in range(count)]:
            raise ValueError("Unexpected AWS revision")

    native = [r["event"] for r in read("stackd.json")["nativeEvents"]
              if r["event"]["eventSource"] == "kms.amazonaws.com"]
    for i, event in enumerate(native, 1):
        # Publisher order is pinned. S03 is the sole scheduled deletion.
        add("native", f"S{i:02}", event, int(i == 3))

    for i, test in enumerate(yaml.safe_load((folder / "panther.yml").read_text())["Tests"], 1):
        if test["Log"]["eventName"] != "ScheduleKeyDeletion":
            add("vendor", f"V{i:02}", test["Log"], 0)
    ecs, = [doc for doc in read("ecs.json")["expected"] if "aws" in doc]
    x = EVENTS["X01"]
    if (json.loads(ecs["event"]["original"]) != x or ecs["event"]["action"] != x["eventName"]
            or ecs["event"]["provider"] != x["eventSource"]
            or ecs["aws"]["cloudtrail"]["flattened"]["response_elements"]["keyState"]
            != x["responseElements"]["keyState"]):
        raise ValueError("Elastic representation changed")

    for cid, name, label in [("E02", "pt-denied", 0), ("E03", "pt-positive", None),
                             ("C01", "bridge", 1)]:
        event = read(name + ".json")
        if (event["source"], event["detail-type"]) != ("aws.kms", "AWS API Call via CloudTrail"):
            raise ValueError(name)
        add("community", cid, event["detail"], label)
    add("community", "C02", read("replay.json"), None)
    add("community", "C03", read("soc.json")["Records"][13], None)
    add("community", "C04", read("schedule_key_deletion.json")["Records"][0], None)
    add("community", "C05", read("disable_key.json")["Records"][0], 0)


def stress():
    # Successful parents TC21/24. Negative controls model an orphaned TC18
    # failure joined to the wrong response. No attempt to manufacture live evidence.
    single, multi = EVENTS["TC21"], EVENTS["TC24"]
    resp = multi["responseElements"]
    arn = resp["keyId"]
    wrong = dict(resp, keyId=arn.replace("us-west-2", "us-east-1"))
    orphan = {k: v for k, v in EVENTS["TC18"].items() if k != "errorCode"}
    lost = dict(orphan, requestParameters=multi["requestParameters"], responseElements=resp)
    for i, (event, outcome) in enumerate([
        (dict(lost, responseElements=wrong), 0),
        (dict(lost, responseElements=dict(resp, keyId=arn.replace("000000000000:", "111111111111:"))), 0),
        (dict(lost, requestParameters={"keyId": arn}, responseElements=wrong), 0),
        (dict(multi, requestParameters={"keyId": arn}), 1),
        (dict(multi, awsRegion="us-east-1", responseElements=wrong), 1),
        (dict(single, responseElements={"keyState": "PendingDeletion"}), 1),
        (dict(multi, errorCode="", errorMessage=""), 1),
        (dict(lost, errorCode="Success"), 0),
        (dict(lost, errorCode="", responseElements=dict(resp, errorMessage="Denied")), 0),
        (dict(multi, responseElements=dict(resp, errorCode=None, errorMessage=None)), 1),
    ], 1):
        add("stress", f"N{i:02}", event, outcome)


def match(path, expr):
    out = subprocess.check_output(["json_matcher", "--event", str(path),
                                   "--test-type", "ndjson", "--expr", expr], text=True)
    return {cid: {f"Line {i}: MATCH": 1, f"Line {i}: NO-MATCH": 0}[line]
            for i, (cid, line) in enumerate(zip(EVENTS, out.splitlines(), strict=True))}


def route(event, target):
    """Reference logic for decoded events. Never infer a decision from a label."""
    if not target:
        return "skip", "other_api"
    r = event.get("responseElements") or {}
    code = (event.get("errorCode") or "").lower()
    if (event.get("errorMessage") or r.get("errorCode") or r.get("errorMessage")
            or code not in ("", "null", "-", "success")):
        return "skip", "error"
    req = (event.get("requestParameters") or {}).get("keyId")
    key = r.get("keyId")
    same = req and key and key.startswith("arn:") and req in (key, key.split("/")[-1])
    state = r.get("keyState")
    if state is None and not code:
        date = str(r.get("deletionDate") or "").strip().lower()
        if same and date not in ("", "-", "null", "none"):
            return "review", "date_only"
        return "gap", "missing_state"
    if (state or "").lower() not in ("pendingdeletion", "pendingreplicadeletion"):
        return "skip", "other_state"
    if req is not None and key is not None and not same:
        return "review", "key_conflict"
    if code:
        return "review", "ambiguous_code"
    if key and key.startswith("arn:"):
        parts = key.split(":", 5)
        if len(parts) != 6 or parts[2] != "kms" or not parts[5].startswith("key/"):
            return "review", "unexpected_arn"
        if event.get("recipientAccountId") and parts[4] != event["recipientAccountId"]:
            return "review", "account_conflict"
        if parts[5].startswith("key/mrk-") and event.get("awsRegion") and parts[3] != event["awsRegion"]:
            return "review", "mrk_region_conflict"
    return "alert", "pending"


def main(folder):
    public(folder)
    stress()
    if len(sys.argv) == 3:
        run = elastic(sys.argv[2], folder, comparison=HERE / "evidence/elastic-triage.esql")
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(["id", "pipeline_error", "mapped_V1", "before", "after"])
        before = {r["id"]: r["triage"] for r in run if r["mode"] == "before"}
        for row in run:
            if row["mode"] == "after":
                writer.writerow([row["id"], row["pipeline_error"], row["lucene"],
                                 before[row["id"]], row["triage"]])
        return
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "events.ndjson"
        path.write_text("\n".join(json.dumps(e) for e in EVENTS.values()))
        hits = {name: match(path, expr) for name, expr in expressions() if name != "B"}
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow("group id api expected request_only no_error V1 date_auto strict_region platform decision reason".split())
    for row in ROWS:
        cid = row["id"]
        e = EVENTS[cid]
        target = hits["base"][cid]
        decision, reason = route(e, target)
        auto = int(decision == "alert")
        key = (e.get("responseElements") or {}).get("keyId", "")
        mismatch = key.startswith("arn:") and e.get("awsRegion") and key.split(":")[3] != e["awsRegion"]
        writer.writerow([row["group"], cid, e["eventName"], row["expected"], target,
                         hits["A"][cid], hits["C"][cid], int(auto or reason == "date_only"),
                         int(auto and not mismatch), auto, decision, reason])


if __name__ == "__main__":
    main(Path(sys.argv[1]))
