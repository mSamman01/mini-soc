#!/usr/bin/env python3
"""misp-alerts.py: list recent MISP alerts (rules 100200-100205) from Wazuh's alert log.

Usage (on the Wazuh manager): sudo python3 misp-alerts.py [minutes]   (default: 10)

For each alert it prints the time (UTC), rule, level, Suricata record type, IPs, port and
flow_id, then the alert's title. Records that share a flow_id came from the same connection.
"""
import json
import sys
from datetime import datetime, timedelta, timezone

ALERTS = "/var/ossec/logs/alerts/alerts.json"
minutes = int(sys.argv[1]) if len(sys.argv) > 1 else 10
since = datetime.now(timezone.utc) - timedelta(minutes=minutes)

count = 0
with open(ALERTS) as f:
    for line in f:
        try:
            alert = json.loads(line)
        except ValueError:          # skip a partly written last line
            continue
        rule = alert.get("rule", {})
        if not rule.get("id", "").startswith("10020"):
            continue
        if datetime.strptime(alert["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z") < since:
            continue
        data = alert.get("data", {})
        count += 1
        print(alert["timestamp"][11:19], rule["id"], "lvl", rule.get("level"),
              data.get("event_type"), data.get("src_ip"), "->", data.get("dest_ip"),
              data.get("dest_port"), "flow", data.get("flow_id"))
        print("    ", rule.get("description"))

print(f"MISP alerts in the last {minutes} minutes: {count}")
