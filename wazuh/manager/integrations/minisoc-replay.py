#!/var/ossec/framework/python/bin/python3
"""minisoc-replay.py: send stored Wazuh alerts to IRIS and Shuffle after the fact (Mini SOC lab, step 4.7e).

Why: soc-tools (IRIS and Shuffle) and the attack VMs don't fit in the laptop's RAM together, so an attack
scenario runs with soc-tools off (decision 2026-12-02, "attack, then replay"). Wazuh still detects and
stores the alerts, but custom-iris.py and custom-shuffle.py can't deliver them. Afterwards, with soc-tools
on, this script reads the stored alerts of a time window and sends each one the normal way.

Run it as the Wazuh service account, which can read the same files as the two integrations:
  sudo -u wazuh /var/ossec/integrations/minisoc-replay.py --since 2026-12-06T18:00 --until 2026-12-06T18:30
Without --send it only lists what it would do (a dry run). Times are UTC, like Wazuh's alerts.

For each stored alert in the window, oldest first:
  1. the same scope check as the integrations (custom-shuffle.py's in_scope: level 10 and up from the lab
     machines, plus MISP matches); other alerts are ignored,
  2. IRIS: asks IRIS whether it already has an alert for this Wazuh id; if not, runs custom-iris.py on it,
  3. Shuffle: if integrations.log has no "sent to Shuffle" line for this Wazuh id, posts it with
     custom-shuffle.py's send_alert(), without the 10-second wait (the IRIS alert was just created),
  4. waits --pace seconds (default 20) before the next one, so a burst doesn't use up VirusTotal's free
     limit of 4 lookups a minute.
Every replayed alert carries an extra field "minisoc_replay" with the replay time, visible in IRIS's raw
alert and in Shuffle's run: detection times are measured in Wazuh, never from replayed copies.
If IRIS can't be asked, nothing is sent (soc-tools is probably off). It never sends more than --max alerts.
"""
import argparse
import gzip
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

import requests

sys.dont_write_bytecode = True                     # /var/ossec/integrations isn't writable for wazuh anyway

ALERTS_DIR = "/var/ossec/logs/alerts"              # alerts.json (today) and YYYY/Mon/ossec-alerts-DD.json(.gz)
INTEGRATIONS_LOG = "/var/ossec/logs/integrations.log"
CUSTOM_IRIS = "/var/ossec/integrations/custom-iris.py"
CUSTOM_SHUFFLE = "/var/ossec/integrations/custom-shuffle.py"
IRIS_URL = "https://192.168.56.20:9443"
IRIS_KEY_FILE = "/etc/minisoc/iris-api.key"        # the same restricted key custom-iris.py uses
IRIS_CERT = "/etc/minisoc/iris-cert.pem"

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
WAZUH_ID = re.compile(r"^[0-9]{1,20}(\.[0-9]{1,20})?$")
SENT_LINE = re.compile(r"custom-shuffle: alert ([0-9.]+) .*: sent to Shuffle")
MAX_WINDOW = timedelta(days=7)


def parse_utc(text):
    """A UTC time given on the command line, such as 2026-12-06T18:00."""
    value = str(text).strip().rstrip("Z")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    raise argparse.ArgumentTypeError(f"not a UTC time like 2026-12-06T18:00: {text!r}")


def alert_time(alert):
    try:
        return datetime.strptime(str(alert.get("timestamp")), "%Y-%m-%dT%H:%M:%S.%f%z")
    except ValueError:
        return None


def alert_files(since, until):
    """Wazuh's daily alert archives for the days of the window, then today's alerts.json."""
    paths, day = [], since.date()
    while day <= until.date():
        base = f"{ALERTS_DIR}/{day:%Y}/{MONTHS[day.month - 1]}/ossec-alerts-{day:%d}.json"
        paths += [base, base + ".gz"]
        day += timedelta(days=1)
    paths.append(f"{ALERTS_DIR}/alerts.json")
    return [p for p in paths if os.path.isfile(p)]


def read_alerts(since, until):
    """Stored alerts with a timestamp inside the window, each Wazuh id once, oldest first."""
    seen, found = set(), []
    for path in alert_files(since, until):
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", errors="replace") as f:
            for line in f:
                if '"timestamp"' not in line:
                    continue
                try:
                    alert = json.loads(line)
                except ValueError:
                    continue                          # a half-written last line, for example
                if not isinstance(alert, dict):
                    continue
                when, wazuh_id = alert_time(alert), str(alert.get("id", ""))
                if when is None or not since <= when <= until or not WAZUH_ID.match(wazuh_id) or wazuh_id in seen:
                    continue
                seen.add(wazuh_id)
                found.append((when, alert))
    found.sort(key=lambda item: item[0])
    return found


def iris_status(wazuh_id, key):
    """True if IRIS has an alert for this Wazuh id, False if not, None if IRIS can't be asked."""
    try:
        r = requests.get(IRIS_URL + "/alerts/filter",
                         params={"source_reference": wazuh_id, "alert_source": "Wazuh", "per_page": 50,
                                 "fields": "alert_id,alert_source_ref"},
                         headers={"Authorization": "Bearer " + key, "Accept": "application/json"},
                         verify=IRIS_CERT, timeout=15, allow_redirects=False)
        body = r.json() if r.status_code == 200 else None
    except (requests.RequestException, ValueError):
        return None
    if not isinstance(body, dict):
        return None
    alerts = (body.get("data") or {}).get("alerts") or []
    # IRIS's filter is a substring match, so only an exact match counts
    return any(isinstance(a, dict) and a.get("alert_source_ref") == wazuh_id for a in alerts)


def shuffle_sent_ids():
    """Wazuh ids that custom-shuffle.py already delivered (its "sent to Shuffle" log lines)."""
    ids = set()
    try:
        with open(INTEGRATIONS_LOG, errors="replace") as f:
            for line in f:
                match = SENT_LINE.search(line)
                if match:
                    ids.add(match.group(1))
    except OSError:
        pass
    return ids


def run_custom_iris(alert):
    """Run custom-iris.py on one alert, as Wazuh would. True if it succeeded."""
    fd, path = tempfile.mkstemp(prefix="minisoc-replay-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(alert, f)
        done = subprocess.run([CUSTOM_IRIS, path], timeout=90,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return done.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        if os.path.exists(path):
            os.remove(path)


def load_shuffle():
    spec = importlib.util.spec_from_file_location("custom_shuffle", CUSTOM_SHUFFLE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description="Replay stored Wazuh alerts to IRIS and Shuffle (dry run unless --send).")
    parser.add_argument("--since", required=True, type=parse_utc, help="start of the window, UTC (2026-12-06T18:00)")
    parser.add_argument("--until", required=True, type=parse_utc, help="end of the window, UTC")
    parser.add_argument("--send", action="store_true", help="really send; without it, only list")
    parser.add_argument("--pace", type=int, default=20, help="seconds between two alerts (default 20)")
    parser.add_argument("--max", type=int, default=25, help="send nothing if more alerts than this are due (default 25)")
    args = parser.parse_args(argv)
    if not timedelta(0) < args.until - args.since <= MAX_WINDOW:
        parser.error("--until must be after --since, and the window at most 7 days")
    if not 0 <= args.pace <= 600 or not 1 <= args.max <= 500:
        parser.error("--pace must be 0 to 600 seconds and --max 1 to 500")

    shuffle = load_shuffle()
    try:
        with open(IRIS_KEY_FILE) as f:
            key = f.read().strip()
    except OSError as e:
        print(f"Cannot read the IRIS key ({e.__class__.__name__}): run this as the wazuh user.")
        return 2

    in_scope = [(when, alert) for when, alert in read_alerts(args.since, args.until) if shuffle.in_scope(alert)]
    print(f"Window {args.since:%Y-%m-%d %H:%M} to {args.until:%Y-%m-%d %H:%M} UTC: "
          f"{len(in_scope)} stored alert(s) in scope.")
    sent_ids = shuffle_sent_ids()
    plan = []
    for when, alert in in_scope:
        wazuh_id = str(alert["id"])
        in_iris = iris_status(wazuh_id, key)
        if in_iris is None:
            print("IRIS can't be asked (is soc-tools up?): stopping, nothing sent.")
            return 1
        to_iris, to_shuffle = not in_iris, wazuh_id not in sent_ids
        plan.append((alert, to_iris, to_shuffle))
        print(f"  {when:%Y-%m-%d %H:%M:%S} {shuffle.describe(alert)}: "
              f"IRIS {'to send' if to_iris else 'already there'}, Shuffle {'to send' if to_shuffle else 'already sent'}")
    todo = [item for item in plan if item[1] or item[2]]
    if not todo:
        print("Nothing to replay.")
        return 0
    if len(todo) > args.max:
        print(f"{len(todo)} alerts to replay, more than --max {args.max}: nothing sent. Narrow the window or raise --max.")
        return 1
    if not args.send:
        print(f"Dry run: {len(todo)} alert(s) would be replayed, {args.pace} s apart. Add --send to send them.")
        return 0

    shuffle.log(f"minisoc-replay: replaying {len(todo)} alert(s) stored between "
                f"{args.since:%Y-%m-%dT%H:%M} and {args.until:%Y-%m-%dT%H:%M} UTC")
    clean = 0
    for number, (alert, to_iris, to_shuffle) in enumerate(todo, 1):
        alert = dict(alert)
        alert["minisoc_replay"] = {"replayed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        iris_ok = run_custom_iris(alert) if to_iris else True
        shuffle_ok = shuffle.send_alert(alert, wait=0) if to_shuffle else True
        clean += iris_ok and shuffle_ok
        print(f"  {number}/{len(todo)} {shuffle.describe(alert)}: "
              f"IRIS {('sent' if iris_ok else 'FAILED') if to_iris else 'skipped (already there)'}, "
              f"Shuffle {('sent' if shuffle_ok else 'FAILED') if to_shuffle else 'skipped (already sent)'}")
        if number < len(todo):
            time.sleep(args.pace)
    shuffle.log(f"minisoc-replay: done, {clean} of {len(todo)} replayed without errors")
    print(f"Done: {clean} of {len(todo)} replayed without errors (details in integrations.log).")
    return 0 if clean == len(todo) else 1


if __name__ == "__main__":
    sys.exit(main())
