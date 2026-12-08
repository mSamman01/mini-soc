#!/usr/bin/env python3
"""minisoc-record-finder: which Shuffle run records hold a secret in plain text. Read-only.

minisoc-secret-scan says *whether* a secret is stored somewhere. When it reports a hit in an
OpenSearch index (a current record, which no merge can remove), this script says *which* run
records hold it and *where* inside them, so the run can be ended or the cause found.

Usage on soc-tools (the `os` helper from docs/status.md, Routines):
    sudo -v
    os GET "workflowexecution-000001/_search?size=10000" | minisoc-record-finder "IRIS key"
    os GET "workflowexecution-000001/_search?size=10000" | minisoc-record-finder --ids-only "IRIS key" > /tmp/leak-ids.txt

With --ids-only, the matching record ids go to standard output, one per line (each checked to be a
UUID), and the report goes to standard error, so the ids can feed the session-end cleanup.

The records arrive on standard input; the secret is read from the terminal in a hidden prompt
(getpass opens /dev/tty), so it never appears on a command line, in the shell history or in a pipe.
Output per matching record: record id, run status, workflow name, start time (UTC), how many places,
and up to 8 JSON paths (for example .workflow.actions[3].parameters[1].value). Never the secret,
never any value. Exit code 0 if no record holds it, 1 if some do, 2 on bad input.
"""
import getpass
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone

MAX_PATHS = 8
MIN_SECRET = 16
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def walk(node, path, secret, hits):
    """Collect the JSON paths of every string that contains the secret."""
    if isinstance(node, dict):
        for key, value in node.items():
            walk(value, f"{path}.{key}", secret, hits)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            walk(value, f"{path}[{i}]", secret, hits)
    elif isinstance(node, str) and secret in node:
        hits.append(path)


def when(epoch):
    try:
        return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OverflowError, OSError):
        return "?"


def main():
    args = sys.argv[1:]
    ids_only = "--ids-only" in args
    args = [a for a in args if a != "--ids-only"]
    label = args[0] if args else "secret"
    out = sys.stderr if ids_only else sys.stdout
    raw = sys.stdin.read()
    try:
        data = json.loads(raw)
        docs = data["hits"]["hits"]
    except (ValueError, KeyError, TypeError):
        print("The input is not an OpenSearch search result (was the os helper defined, and sudo -v run?).", file=out)
        return 2
    secret = getpass.getpass(f"Paste the {label} (hidden), then press Enter: ").strip()
    if len(secret) < MIN_SECRET:
        print(f"That is shorter than {MIN_SECRET} characters: not searching (too many false matches).", file=out)
        return 2

    print(f"Looking for a {len(secret)}-character {label} in {len(docs)} run record(s) ...", file=out)
    statuses = Counter()
    found = 0
    for doc in docs:
        src = doc.get("_source") or {}
        hits = []
        walk(src, "", secret, hits)
        if not hits:
            continue
        found += 1
        status = str(src.get("status", "?"))
        statuses[status] += 1
        workflow = (src.get("workflow") or {}).get("name", "?")
        record_id = str(doc.get("_id", "?"))
        print(f"  record {record_id}  status {status}  workflow {workflow}  "
              f"started {when(src.get('started_at'))}  places {len(hits)}", file=out)
        for path in hits[:MAX_PATHS]:
            print(f"      {path}", file=out)
        if len(hits) > MAX_PATHS:
            print(f"      ... and {len(hits) - MAX_PATHS} more", file=out)
        if ids_only:
            if UUID.match(record_id):
                print(record_id)
            else:
                print(f"      (id not printed for cleanup: not a UUID)", file=out)
    secret = None
    summary = ", ".join(f"{n} {s}" for s, n in sorted(statuses.items())) or "none"
    print(f"== Result: {found} of {len(docs)} record(s) hold the {label} (by status: {summary})", file=out)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
