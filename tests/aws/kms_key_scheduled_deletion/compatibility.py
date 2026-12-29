"""Convert the checked-in Sigma rule and replay only in disposable network-isolated containers."""
import csv
import hashlib
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

import yaml

from compare import HERE, RULE, load_cases

OUT = HERE / "compatibility"
EVENTS, ROWS = load_cases()
with (HERE / "results.csv").open() as f:
    REFERENCE = {row["id"]: int(row["C"]) for row in csv.DictReader(f)}


def extra_cases(folder):
    """Diagnostic mutations and external fixtures stay out of the primary score."""
    for filename, digest in {
        "elastic-schedule.log": "7a044e311303c4661264ee85fb3de9db07eaa2103e4d12d88a144cc1ed1fa677",
        "elastic-disable.log": "b7b6e86e5df6db32eb41e1d62246a326674dd8f74cd219f4da7e47218f1a75ff",
        "panther.yml": "8b7f18d44e5857b2c1857b54bfc1b77265a0d5f97b9a80192f6b53491e2f1fbb",
    }.items():
        if hashlib.sha256((folder / filename).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Unexpected fixture revision: {filename}")
    ok, denied = EVENTS["TC21"], EVENTS["TC18"]
    date = {k: v for k, v in ok["responseElements"].items() if k != "keyState"}
    orphan = {k: v for k, v in denied.items() if k != "errorCode"}
    stale = dict(date, keyId=date["keyId"].replace(ok["requestParameters"]["keyId"],
                                                  denied["requestParameters"]["keyId"]))
    padding = {"additionalEventData": {"padding": "x" * 6100}}
    diagnostics = [
        (dict(ok, errorCode="null"), 1),
        (dict(ok, errorCode="-"), 1),
        (dict(denied, responseElements=stale), 0),
        (dict(orphan, responseElements=dict(stale, keyState="Enabled")), 0),
        (dict(orphan, responseElements=date), 0),
        (dict(orphan, responseElements=dict(stale, keyState="PendingDeletion", errorCode="AccessDenied")), 0),
        (dict(ok, eventSource="example.invalid"), 0),
        (dict(orphan, responseElements=dict(stale, deletionDate="-")), 0),
        (padding | ok, 1),
        (orphan | {"responseElements": dict(stale, keyState="PendingDeletion")} | padding |
         {"errorCode": "AccessDenied"}, 0),
    ]
    external = [(json.loads((folder / "elastic-schedule.log").read_text()), 1),
                (json.loads((folder / "elastic-disable.log").read_text()), 0)]
    tests = yaml.safe_load((folder / "panther.yml").read_text())["Tests"]
    external.extend((c["Log"], int(c["ExpectedResult"])) for c in tests
                    if c["Log"]["eventName"] == "ScheduleKeyDeletion")
    if len(external) != 4:
        raise ValueError("Unexpected vendor test count")
    # Stress the distinct costs of dropping evidence and joining the wrong response.
    multi = EVENTS["TC24"]
    pending = dict(stale, keyState="PendingDeletion")
    challenges = [
        (dict(orphan, responseElements=stale), 0),
        (dict(orphan, responseElements=dict(pending, errorMessage="Example denial")), 0),
        (dict(ok, responseElements=dict(ok["responseElements"], errorCode=None, errorMessage=None)), 1),
        (dict(multi, responseElements={k: v for k, v in multi["responseElements"].items() if k != "keyState"}), 1),
        (dict(orphan, responseElements=ok["responseElements"]), 0),
        (dict(ok, requestParameters=None), 1),
        (dict(orphan, responseElements=pending), 0),
    ]
    for group, prefix, cases in [("diagnostic", "D", diagnostics), ("external", "X", external),
                                 ("challenge", "H", challenges)]:
        for n, (event, expected) in enumerate(cases, 1):
            cid = f"{prefix}{n:02}"
            EVENTS[cid] = event
            ROWS.append(dict(group=group, id=cid, expected=expected))


def convert():
    from sigma.backends.elasticsearch import ESQLBackend, LuceneBackend
    from sigma.backends.splunk import SplunkBackend
    from sigma.collection import SigmaCollection
    from sigma.processing.pipeline import ProcessingPipeline

    for name, backend in [("splunk.spl", SplunkBackend), ("elastic.lucene", LuceneBackend),
                          ("elastic.esql", ESQLBackend), ("elastic-aws.lucene", LuceneBackend),
                          ("elastic-aws.esql", ESQLBackend)]:
        pipe = None
        if name.startswith("elastic-aws"):
            pipe = ProcessingPipeline.from_yaml((OUT / "elastic-aws.yml").read_text())
        query, = backend(pipe).convert(SigmaCollection.from_yaml(RULE.read_text()))
        (OUT / name).write_text(query + "\n")
        if backend is not ESQLBackend:
            doc = yaml.safe_load(RULE.read_text())
            doc["detection"]["selection_no_error"].update({
                "responseElements.errorCode": None, "responseElements.errorMessage": None})
            guard, = backend(pipe).convert(SigmaCollection.from_yaml(yaml.safe_dump(doc)))
            (OUT / ("guard-" + name)).write_text(guard + "\n")


def docker(command, data=""):
    return subprocess.run(["docker", *command], text=True, input=data, stdout=subprocess.PIPE,
                          check=True, timeout=120).stdout


def write_csv(name, records):
    with (OUT / name).open("w", newline="") as f:
        writer = csv.DictWriter(f, list(records[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)


def results(mode, hits, decisions=None):
    for test, ids in hits.items():
        if ids is not None and not ids <= EVENTS.keys():
            raise ValueError(f"Unexpected IDs from {test}")
    if decisions is not None and (not decisions.keys() <= EVENTS.keys() or
                                  not set(decisions.values()) <= {"alert", "review", "gap"}):
        raise ValueError("Unexpected triage result")
    for row in ROWS:
        cid = row["id"]
        values = {k: "ERROR" if v is None else int(cid in v) for k, v in hits.items()}
        yield dict(mode=mode, group=row["group"], id=cid, expected=row["expected"],
                   reference=REFERENCE.get(cid), **values,
                   triage=decisions.get(cid, "skip") if decisions is not None else "n/a")


def elastic(container, folder, *, comparison=None):
    def api(method, route, body):
        data = body if isinstance(body, str) else json.dumps(body)
        reply = json.loads(docker(["exec", "-i", container, "curl", "-sS", "-X", method,
                                  "-H", "Content-Type: application/json", "--data-binary", "@-",
                                  "http://localhost:9200/" + route], data))
        if reply.get("error"):
            raise ValueError(reply["error"]["reason"])
        if reply.get("timed_out") or reply.get("_shards", {}).get("failed") or reply.get("is_partial"):
            raise ValueError("Incomplete response")
        return reply

    raw = (folder / "elastic-cloudtrail.yml").read_bytes()
    if hashlib.sha256(raw).hexdigest() != "9a12b346d2df14f5351b0e4743e2d12e5862dc22be40b04daf4445a7397a989f":
        raise ValueError("Unexpected CloudTrail pipeline revision")
    prefix = "kms-" + uuid.uuid4().hex[:10]
    api("PUT", "_ingest/pipeline/" + prefix, yaml.safe_load(raw))
    mapping = yaml.safe_load((OUT / "elastic-aws.yml").read_text())["transformations"][0]["mapping"]
    records, errors = [], []

    modes = ["raw", "null_value", "nested", "all", "flattened", "keyword", "minimal", "none", "replay"]
    for mode in (["flattened"] if comparison else modes):
        aws = mode not in ("raw", "null_value", "nested")
        index = prefix + "-" + mode
        fields = mapping if aws else {k: k for k in mapping}
        properties = {"case_id": {"type": "keyword"}}
        for key, field in fields.items():
            if key.startswith("responseElements.") and (aws or mode == "nested"):
                continue
            properties[field] = {"type": "keyword"}
        if aws:
            if comparison:
                properties["cloud.region"] = {"type": "keyword"}
                properties["aws.cloudtrail.recipient_account_id"] = {"type": "keyword"}
            properties["aws.cloudtrail.flattened.response_elements"] = {"type": "flattened"}
            properties["aws.cloudtrail.flattened.request_parameters"] = {"type": "flattened"}
            properties["aws.cloudtrail.response_elements"] = {"type": "keyword", "ignore_above": 8191}
            properties["event.kind"] = {"type": "keyword"}
        if mode == "null_value":
            for key in ["errorCode", "errorMessage"]:
                properties[key]["null_value"] = "__NULL__"
        if mode == "nested":
            children = {k.split(".", 1)[1]: {"type": "keyword"}
                        for k in fields if k.startswith("responseElements.")}
            properties["responseElements"] = {"type": "nested", "properties": children}
        api("PUT", index, {"settings": {"number_of_replicas": 0},
                           "mappings": {"dynamic": False, "properties": properties}})
        if mode == "replay":
            # Only use originals actually retained in _source. Deduplicate identical copies.
            originals = {}
            for prior in ("keyword", "minimal", "none"):
                data = api("POST", f"{prefix}-{prior}/_search",
                           {"size": len(EVENTS), "_source": ["event.original"]})
                saved = {h["_id"]: h["_source"]["event"]["original"] for h in data["hits"]["hits"]}
                if (originals and saved != originals) or {k: json.loads(v) for k, v in saved.items()} != EVENTS:
                    raise ValueError(f"Changed or incomplete original records in {prior}")
                originals = saved
        lines = []
        for cid, event in EVENTS.items():
            if mode == "replay":
                doc = {"message": originals[cid], "_conf": {"retain": "flattened"}}
            else:
                doc = {"message": json.dumps(event), "_conf": {"retain": mode}} if aws else event
            lines += [json.dumps({"index": {"_id": cid}}), json.dumps(dict(doc, case_id=cid))]
        route = index + "/_bulk?refresh=true" + ("&pipeline=" + prefix if aws else "")
        bulk = api("POST", route, "\n".join(lines) + "\n")
        if bulk["errors"]:
            raise ValueError(next(i for i in bulk["items"] if "error" in i["index"]))

        def search(q):
            result = api("POST", index + "/_search", {"size": len(EVENTS), "_source": False, "query": q})
            return {h["_id"] for h in result["hits"]["hits"]}

        if search({"match_all": {}}) != EVENTS.keys():
            raise ValueError("Incomplete index")
        hits = {}
        for key, field in fields.items():
            if key in ("eventSource", "eventName"):
                continue
            exists = {"exists": {"field": field}}
            if mode == "nested" and key.startswith("responseElements."):
                exists = {"nested": {"path": "responseElements", "query": exists}}
            hits[key] = search(exists)
        hits["response_text"] = search({"exists": {"field": "aws.cloudtrail.response_elements"}})
        hits["pipeline_error"] = search({"term": {"event.kind": "pipeline_error"}})
        name = "elastic-aws" if aws else "elastic"
        lucene = (OUT / (name + ".lucene")).read_text().strip()
        hits["lucene"] = search({"query_string": {"query": lucene}})
        if comparison:
            if hits["pipeline_error"]:
                raise ValueError("CloudTrail ingestion failed")
            for label, file in [("before", OUT / "elastic-triage.esql"), ("after", comparison)]:
                query = file.read_text().replace("logs-aws.cloudtrail-*", index)
                data = api("POST", "_query", {"query": query + " | keep case_id, decision | limit 1000"})
                records.extend(results(label, hits, dict(data["values"])))
            return records
        guard = (OUT / ("guard-" + name + ".lucene")).read_text().strip()
        hits["guard"] = search({"query_string": {"query": guard}})
        if aws:
            raw_query = (OUT / "elastic.lucene").read_text().strip()
            hits["unmapped"] = search({"query_string": {"query": raw_query}})
        else:
            hits["unmapped"] = hits["lucene"]
        tasks = {"esql": name + ".esql"}
        if aws:
            tasks["adapted"] = "elastic-aws-extract.esql"
        for key, file in tasks.items():
            query = (OUT / file).read_text().strip().replace("from * ", f"from {index} ")
            query = query.replace("logs-aws.cloudtrail-*", index)
            try:
                data = api("POST", "_query", {"query": query + " | keep case_id | limit 1000"})
                hits[key] = {v[0] for v in data["values"]}
            except ValueError as error:
                if key != "esql" or f'Unknown column [{fields["responseElements.keyState"]}]' not in str(error):
                    raise
                hits[key] = None
                errors.append(f"{mode}/{key}: {error}".replace(index, "<index>"))
        if mode == "nested":
            hits["adapted"] = search(json.loads((OUT / "elastic-nested.json").read_text())["query"])
        elif not aws:
            hits["adapted"] = hits["esql"]
        decisions = None
        if mode in ("all", "flattened", "replay"):
            query = (OUT / "elastic-triage.esql").read_text().replace("logs-aws.cloudtrail-*", index)
            data = api("POST", "_query", {"query": query + " | keep case_id, decision | limit 1000"})
            decisions = dict(data["values"])
            print("Triage", decisions, flush=True)
        print(mode, {k: len(v) if v is not None else "ERROR" for k, v in hits.items()}, flush=True)
        records.extend(results(mode, hits, decisions))
    write_csv("elastic.csv", records)
    (OUT / "elastic-errors.txt").write_text("\n".join(errors) + "\n")
    print(*errors, sep="\n")


def splunk(container):
    cmd = ["exec", "-i", "--user", "splunk", container, "sh", "-c"]

    def search(query):
        raw = docker(cmd + ['curl -ksS -u "admin:$SPLUNK_PASSWORD" '
                            '--data-urlencode search@- -d output_mode=json '
                            'https://127.0.0.1:8089/servicesNS/admin/search/search/v2/jobs/export'], query)
        output = {}
        for line in raw.splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(raw[:450]) from exc
            for message in item.get("messages", []):
                if message["type"] in ("ERROR", "FATAL", "WARN"):
                    raise ValueError(message)
            if not item.get("preview") and "result" in item:
                row = item["result"]
                if row["case_id"] in output:
                    raise ValueError("Repeated case")
                output[row["case_id"]] = row
        return output

    # Test the built-in _json sourcetype separately from pure search-time extraction.
    path = f"/tmp/kms_{uuid.uuid4().hex[:10]}.ndjson"
    lines = [json.dumps({"case_id": cid, **event}, separators=(",", ":")) for cid, event in EVENTS.items()]
    docker(cmd + [f"cat > {path}"], "\n".join(lines) + "\n")
    docker(cmd + ['curl -kfsS -u "admin:$SPLUNK_PASSWORD" '
                  f'-d name={path} -d sourcetype=_json -d index=main '
                  'https://127.0.0.1:8089/services/data/inputs/oneshot'])
    indexed = f'search index=main source="{path}" earliest=0 latest=+1d'
    for _ in range(12):
        present = search(indexed + ' | table case_id')
        if present.keys() == EVENTS.keys():
            break
        time.sleep(2)
    else:
        raise ValueError(f"Incomplete _json input: {EVENTS.keys() - present.keys()}")

    # Drop index-time fields before testing each extractor on the very same raw bytes.
    base = indexed + " | table case_id _raw"
    check = search(base + """ | eval digest=sha256(_raw),
        leaked=if(isnotnull(eventSource) OR isnotnull(eventName) OR isnotnull('responseElements.keyState') OR
                  isnotnull(errorCode) OR isnotnull(errorMessage) OR isnotnull('responseElements.errorCode') OR
                  isnotnull('responseElements.errorMessage'),1,0)
        | table case_id digest leaked""")
    for cid, line in zip(EVENTS, lines, strict=True):
        if check[cid]["digest"] != hashlib.sha256(line.encode()).hexdigest() or check[cid]["leaked"] != "0":
            raise ValueError(f"Unexpected raw data or pre-extracted fields for {cid}")
    query = (OUT / "splunk.spl").read_text().strip()
    # Automatic spath also extracts the harness ID. Drop the first copy to avoid a multivalue ID.
    extractors = {"indexed": "", "spath": "| fields - case_id | spath",
                  "explicit": (OUT / "splunk-spath.spl").read_text().strip(),
                  "json": (OUT / "splunk-json.spl").read_text().strip()}
    records = []
    for mode, extract in extractors.items():
        head = indexed if mode == "indexed" else f"{base} {extract}"
        check = search(head + """ | eval state=if(isnull('responseElements.keyState'),0,1),
            code=if(isnull(errorCode),0,1), msg=if(isnull(errorMessage),0,1),
            resp_code=if(isnull('responseElements.errorCode'),0,1),
            resp_msg=if(isnull('responseElements.errorMessage'),0,1)
            | table case_id state code msg resp_code resp_msg""")
        if check.keys() != EVENTS.keys():
            raise ValueError(f"Incomplete events for {mode}: {len(check)}")
        hits = {f: {k for k, row in check.items() if row[f] == "1"}
                for f in ["state", "code", "msg", "resp_code", "resp_msg"]}
        clause = " " if mode == "indexed" else " | search "
        hits["spl"] = set(search(head + clause + query + " | table case_id"))
        guard = (OUT / "guard-splunk.spl").read_text().strip()
        hits["guard"] = set(search(head + clause + guard + " | table case_id"))
        decisions = None
        if mode in ("indexed", "json"):
            source = indexed if mode == "indexed" else base
            triage = (OUT / "splunk-triage.spl").read_text()
            answer = search(source + " " + triage + " | table case_id decision")
            decisions = {cid: row["decision"] for cid, row in answer.items()}
            print("Triage", decisions, flush=True)
        print(mode, {k: len(v) for k, v in hits.items()}, flush=True)
        records.extend(results(mode, hits, decisions))
    write_csv("splunk.csv", records)


if __name__ == "__main__":
    convert()
    if len(sys.argv) > 1:
        engine, name, directory = sys.argv[1:]
        extra_cases(Path(directory))
        mode = docker(["inspect", "-f", "{{.HostConfig.NetworkMode}}", name]).strip()
        if mode != "none":
            raise SystemExit("Use a disposable --network none container")
        if engine == "elastic":
            elastic(name, Path(directory))
        elif engine == "splunk":
            splunk(name)
        else:
            raise SystemExit("Expected elastic or splunk")
