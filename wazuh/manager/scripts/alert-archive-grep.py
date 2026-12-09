#!/usr/bin/env python3
"""alert-archive-grep.py - search Wazuh's alert archive. Read-only.

Usage (on the Wazuh manager, as root, with Wazuh's own Python):
    sudo /var/ossec/framework/python/bin/python3 alert-archive-grep.py REGEX [--since YYYY-MM-DD]

What it does, in order:
  1. Finds every daily alert file under /var/ossec/logs/alerts/<year>/<Mon>/
     (ossec-alerts-DD.json or .json.gz) and sorts them by real date
     (not by month name, which would put Dec before Nov).
  2. Reads each file line by line. Every line is one alert in JSON.
  3. Keeps the alerts whose raw JSON text matches REGEX (case-insensitive),
     so a match anywhere counts: the log line, the user, the source IP, the rule.
  4. Prints one line per match:
        time | agent | rule id | level | rule description | the log line (shortened)
  5. Prints totals by rule, by agent and by day.

It never writes anything on the manager; the output goes to the screen
(redirect it to a file in your own home folder or /tmp if you want to keep it).
"""
import argparse
import glob
import gzip
import json
import os
import re
from collections import Counter
from datetime import date

BASE = "/var/ossec/logs/alerts"
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def daily_files(since):
    """Return [(date, path)] for every daily alert file, oldest first."""
    found = {}
    for path in glob.glob(os.path.join(BASE, "*", "*", "ossec-alerts-*.json*")):
        if not (path.endswith(".json") or path.endswith(".json.gz")):
            continue                      # skip checksum files and anything else
        parts = path.split(os.sep)
        try:
            year = int(parts[-3])
            month = MONTHS[parts[-2]]
            day = int(os.path.basename(path).split("-")[2].split(".")[0])
        except (ValueError, KeyError, IndexError):
            continue
        when = date(year, month, day)
        if since and when < since:
            continue
        # If a day exists both as .json and .json.gz, read it once.
        found.setdefault(when, path)
    return sorted(found.items())


def open_any(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "rt", encoding="utf-8", errors="replace")


def one_line(text, width):
    text = " ".join(str(text).split())     # newlines and tabs become single spaces
    return text if len(text) <= width else text[: width - 3] + "..."


def main():
    parser = argparse.ArgumentParser(description="Search Wazuh's alert archive (read-only).")
    parser.add_argument("regex", help="regular expression, matched case-insensitively against each alert's JSON")
    parser.add_argument("--since", help="only read files from this day on (YYYY-MM-DD)")
    args = parser.parse_args()

    pattern = re.compile(args.regex, re.IGNORECASE)
    since = date.fromisoformat(args.since) if args.since else None
    files = daily_files(since)
    if not files:
        print("No alert files found under " + BASE)
        return

    print("Archive: {} daily files, {} to {}".format(len(files), files[0][0], files[-1][0]))
    print("Search: /{}/ (case-insensitive)".format(args.regex))
    print()

    by_rule, by_agent, by_day = Counter(), Counter(), Counter()
    unreadable = 0
    for when, path in files:
        with open_any(path) as handle:
            for raw in handle:
                if not pattern.search(raw):
                    continue
                try:
                    alert = json.loads(raw)
                except ValueError:
                    unreadable += 1
                    continue
                rule = alert.get("rule", {})
                agent = alert.get("agent", {}).get("name", "?")
                rule_id = str(rule.get("id", "?"))
                level = rule.get("level", "?")
                description = rule.get("description", "")
                log_line = alert.get("full_log") or json.dumps(alert.get("data", {}), sort_keys=True)
                print("{} | {} | {} | {} | {} | {}".format(
                    alert.get("timestamp", "?")[:19], agent, rule_id, level,
                    one_line(description, 55), one_line(log_line, 230)))
                by_rule["{} (level {}) {}".format(rule_id, level, one_line(description, 50))] += 1
                by_agent[agent] += 1
                by_day[str(when)] += 1

    total = sum(by_agent.values())
    print()
    print("== {} matching alerts ==".format(total))
    if unreadable:
        print("({} matching lines were not valid JSON and were skipped)".format(unreadable))
    for title, counter in (("By rule", by_rule), ("By agent", by_agent), ("By day", by_day)):
        print(title + ":")
        for key, count in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])) if title != "By day" else sorted(counter.items()):
            print("  {:>5}  {}".format(count, key))


if __name__ == "__main__":
    main()
