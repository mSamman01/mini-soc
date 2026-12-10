#!/usr/bin/env python3
"""minisoc-queue-purge.py: remove queued Shuffle runs that were started by one Wazuh rule (Mini SOC lab).

Why (2026-12-10, milestone 7 scenario 1): a rootcheck false-positive storm (Wazuh rule 521) sent 337
alerts to Shuffle. With soc-tools' 2 vCPUs the backlog would have run for more than an hour, so orborus
was stopped and the runs stayed queued. This script deletes only the queued runs of the given rule and
their run records, and keeps every other queued run (for example replayed brute-force alerts), so
orborus can finish those after it is started again.

Run on soc-tools, as root, while orborus is stopped:
    sudo python3 -I minisoc-queue-purge.py --rule 521            # dry run: counts only
    sudo python3 -I minisoc-queue-purge.py --rule 521 --apply    # delete

What it does:
  1. reads every document of the run queue (workflowqueue-shuffle); these only point at runs,
  2. reads each run's record in workflowexecution-000001 (status and execution_argument only) and finds
     the Wazuh rule id in the alert the run received,
  3. prints counts by rule and by record status,
  4. with --apply: deletes the matching queue documents, then the matching run records that are still
     EXECUTING, and prints what OpenSearch reports as deleted.
It prints counts and ids only, never document contents. The OpenSearch admin password is read inside
the container and passed to curl through a pipe, as in the lab's other Shuffle scripts.
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
from collections import Counter

QUEUE = "workflowqueue-shuffle"
RUNS = "workflowexecution-000001"
# curl runs inside the OpenSearch container; the password never leaves it.
SH = ('printf "user = \\"admin:%s\\"\\n" "$OPENSEARCH_INITIAL_ADMIN_PASSWORD" | '
      'if [ -n "$3" ]; then curl -sk -K - -X "$1" -H "Content-Type: application/json" --data-binary "$3" "https://localhost:9200/$2"; '
      'else curl -sk -K - -X "$1" "https://localhost:9200/$2"; fi')


def os_req(method, path, body=None):
    data = json.dumps(body) if body is not None else ""
    out = subprocess.run(["docker", "exec", "shuffle-opensearch", "sh", "-c", SH, "_", method, path, data],
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def find_rule_id(obj):
    """Return the first rule.id found in a (possibly nested) alert object, or None.
    Shuffle may store the webhook body as a JSON string inside another JSON object, so strings that
    look like JSON are parsed too."""
    if isinstance(obj, dict):
        rule = obj.get("rule")
        if isinstance(rule, dict) and "id" in rule:
            return str(rule["id"])
        for value in obj.values():
            found = find_rule_id(value)
            if found:
                return found
    elif isinstance(obj, list):
        for value in obj:
            found = find_rule_id(value)
            if found:
                return found
    elif isinstance(obj, str) and obj.strip()[:1] in ("{", "["):
        try:
            return find_rule_id(json.loads(obj))
        except ValueError:
            return None
    return None


RULE_IN_TEXT = re.compile(r'"rule"\s*:\s*\{.*?"id"\s*:\s*"(\d+)"', re.S)


def rule_id_of(argument):
    """The Wazuh rule id inside a run's execution_argument, whatever way Shuffle stored it."""
    try:
        parsed = json.loads(argument) if isinstance(argument, str) else argument
    except ValueError:
        parsed = None
    found = find_rule_id(parsed) if parsed is not None else None
    if not found and isinstance(argument, str):
        match = RULE_IN_TEXT.search(argument.replace("\\", ""))   # escaped quotes become plain quotes
        found = match.group(1) if match else None
    return found or "unknown"


def shape(obj, depth=0):
    """Key names and value types only (never values), to show how an argument is stored."""
    if depth > 2:
        return "..."
    if isinstance(obj, dict):
        return {key: shape(value, depth + 1) for key, value in list(obj.items())[:25]}
    if isinstance(obj, list):
        return [shape(obj[0], depth + 1)] if obj else []
    if isinstance(obj, str):
        return f"str({len(obj)})"
    return type(obj).__name__


def main():
    parser = argparse.ArgumentParser(description="Delete queued Shuffle runs of one Wazuh rule (dry run unless --apply).")
    parser.add_argument("--rule", required=True, help="Wazuh rule id whose queued runs to delete, e.g. 521")
    parser.add_argument("--apply", action="store_true", help="really delete; without it, only count")
    args = parser.parse_args()
    if socket.gethostname() != "soc-tools" or os.geteuid() != 0:
        print("STOP: run this on soc-tools with sudo")
        return 1
    running = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()
    if "shuffle-orborus" in running:
        print("STOP: shuffle-orborus is running; stop it first so the queue doesn't change underneath")
        return 1

    # The queue documents only point at runs (their execution_argument is empty in Shuffle 2.3.0);
    # the alert each run received is stored in the run record, so classify by that.
    hits = os_req("GET", QUEUE + "/_search?size=10000&_source=execution_id")["hits"]["hits"]
    exec_ids = [hit.get("_source", {}).get("execution_id") for hit in hits]
    runs = {}
    wanted = sorted({e for e in exec_ids if e})
    if wanted:
        docs = os_req("POST", RUNS + "/_mget?_source=status,execution_argument", {"ids": wanted})["docs"]
        for doc in docs:
            if doc.get("found"):
                source = doc.get("_source", {})
                argument = source.get("execution_argument")
                rule_id = rule_id_of(argument) if argument else "empty"
                runs[doc["_id"]] = (source.get("status", "?"), rule_id,
                                    argument if rule_id in ("unknown", "empty") else None)

    by_rule, statuses, purge_queue_ids, executing_ids = Counter(), Counter(), [], []
    first_unknown = None
    for hit, exec_id in zip(hits, exec_ids):
        status, rule_id, raw = runs.get(exec_id, ("no record", "no run record", None))
        by_rule[rule_id] += 1
        if raw is not None and first_unknown is None:
            first_unknown = raw
        if rule_id == args.rule:
            purge_queue_ids.append(hit["_id"])
            statuses[status] += 1
            if status == "EXECUTING":
                executing_ids.append(exec_id)

    print(f"Queue {QUEUE}: {len(hits)} queued run(s), {len(runs)} with a run record. By Wazuh rule:")
    for rule_id, count in sorted(by_rule.items(), key=lambda kv: -kv[1]):
        print(f"  rule {rule_id}: {count}{'   <- to delete' if rule_id == args.rule else '   (kept)'}")
    if first_unknown is not None:
        try:
            parsed = json.loads(first_unknown) if isinstance(first_unknown, str) else first_unknown
        except ValueError:
            parsed = first_unknown
        print("  Structure of one unclassified argument (key names and types only):")
        print("   ", json.dumps(shape(parsed))[:1500])
    print(f"Run records of the rule-{args.rule} runs, by status: {dict(statuses)}")

    if not args.apply:
        print(f"Dry run: would delete {len(purge_queue_ids)} queue document(s) and {len(executing_ids)} EXECUTING run record(s). Add --apply.")
        return 0
    if not purge_queue_ids:
        print("Nothing to delete.")
        return 0
    result = os_req("POST", QUEUE + "/_delete_by_query?refresh=true", {"query": {"ids": {"values": purge_queue_ids}}})
    print(f"Queue: deleted {result.get('deleted')} of {len(purge_queue_ids)} (failures: {len(result.get('failures', []))})")
    if executing_ids:
        result = os_req("POST", RUNS + "/_delete_by_query?refresh=true", {"query": {"ids": {"values": executing_ids}}})
        print(f"Run records: deleted {result.get('deleted')} of {len(executing_ids)} (failures: {len(result.get('failures', []))})")
    left = os_req("GET", QUEUE + "/_count")["count"]
    print(f"Queue now holds {left} run(s); these are kept for orborus.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
