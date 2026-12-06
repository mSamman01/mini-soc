#!/var/ossec/framework/python/bin/python3
"""custom-shuffle.py: send Wazuh alerts to the Shuffle workflow minisoc-enrich (Mini SOC lab, step 4.7).

wazuh-integratord runs this for every alert at or above the <level> set in ossec.conf, with the path
of a file that holds the alert as JSON. The script:
  1. decides whether the alert belongs in Shuffle: the same scope as IRIS (level 10 and up from the lab
     machines, plus every MISP match; the laptop, agent 001, is left out),
  2. hands the alert to a background copy of itself and returns at once. wazuh-integratord runs the
     integrations one after the other and waits for each, so a script that waited would hold up
     every alert behind it, including the ones going to IRIS,
  3. the background copy waits 10 seconds, so the IRIS alert for the same Wazuh alert exists before
     Shuffle's iris_find step looks for it, then posts the alert to Shuffle's webhook:
       - TLS is checked against Shuffle's own lab certificate only (/etc/minisoc/shuffle-cert.pem),
       - with the secret header the webhook requires (so only Wazuh can start the workflow),
       - one retry 30 seconds later if Shuffle doesn't answer (soc-tools can freeze for about a minute),
  4. writes one line per alert to integrations.log: sent (with Shuffle's execution id), skipped, or
     not sent and why. The log never contains the webhook URL, the header or attacker-chosen text.

The webhook URL and the header are secrets (the repo is public). They live only in
/etc/minisoc/shuffle-webhook.json (root:wazuh 640), never in ossec.conf or in this file.
The replay script (step 4.7e) reuses send_alert() with wait=0.
"""
import json
import os
import re
import sys
import time
from datetime import datetime

import requests

CONFIG_FILE = "/etc/minisoc/shuffle-webhook.json"  # root:wazuh 640: {"url", "header_name", "header_value"}
SHUFFLE_CERT = "/etc/minisoc/shuffle-cert.pem"     # Shuffle's self-signed lab certificate
LOG_FILE = "/var/ossec/logs/integrations.log"

# Alerts may only ever go to the lab's Shuffle webhook, whatever the config file says.
WEBHOOK_URL = re.compile(r"^https://192\.168\.56\.20:3443/api/v1/hooks/webhook_[0-9a-f-]{36}$")
HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
HEADER_VALUE = re.compile(r"^[A-Za-z0-9_-]{32,256}$")  # letters, digits, - and _ only: no spaces,
                                                      # line breaks, "=" or ":" to confuse header parsing

# Which alerts go to Shuffle (decision 2026-12-06): the same as IRIS (custom-iris.py).
MIN_LEVEL = 10
LAB_AGENTS = {"000", "002", "003"}                 # wazuh-manager, aegis-victim, soc-tools

WAIT_BEFORE_SEND = 10                              # seconds; lets IRIS create its alert first
TIMEOUT = 30                                       # seconds per attempt
RETRY_AFTER = 30                                   # seconds between the two attempts


def log(message):
    with open(LOG_FILE, "a") as f:
        f.write(f"{datetime.now():%Y/%m/%d %H:%M:%S} custom-shuffle: {message}\n")


def digits(value, limit=24):
    """Only digits and dots: Wazuh ids, rule ids and agent ids are logged through this."""
    return re.sub(r"[^0-9.]", "", str(value))[:limit] or "?"


def describe(alert):
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    return (f"alert {digits(alert.get('id'))} rule {digits(rule.get('id'))} "
            f"level {digits(rule.get('level'))} agent {digits(agent.get('id'))}")


def in_scope(alert):
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0
    groups = rule.get("groups") if isinstance(rule.get("groups"), list) else []
    is_misp = "misp" in groups
    agent_id = str(agent.get("id", "000"))
    return level >= MIN_LEVEL and (agent_id in LAB_AGENTS or is_misp)


def load_config():
    """The webhook URL and the authentication header, checked before use."""
    with open(CONFIG_FILE) as f:
        config = json.load(f)
    url = str(config.get("url", "")).strip()
    name = str(config.get("header_name", "")).strip()
    value = str(config.get("header_value", "")).strip()
    if not WEBHOOK_URL.match(url):
        raise ValueError("url is not the lab's Shuffle webhook")
    if not HEADER_NAME.match(name) or not HEADER_VALUE.match(value):
        raise ValueError("header_name or header_value is not valid")
    return url, {name: value}


def send_alert(alert, wait=WAIT_BEFORE_SEND):
    """Post one alert to Shuffle. Returns True if Shuffle started the workflow."""
    what = describe(alert)
    try:
        url, auth = load_config()
    except (OSError, ValueError) as e:
        log(f"{what}: NOT sent, config problem ({e.__class__.__name__}: {e})")
        return False
    if wait:
        time.sleep(wait)
    headers = {"Content-Type": "application/json", **auth}
    body = json.dumps(alert)
    problem = "no attempt made"
    for attempt in (1, 2):
        try:
            r = requests.post(url, data=body, headers=headers, verify=SHUFFLE_CERT,
                              timeout=TIMEOUT, allow_redirects=False)
        except requests.RequestException as e:
            problem = e.__class__.__name__
        else:
            try:
                answer = r.json() if r.status_code == 200 else {}
            except ValueError:
                answer = {}
            if r.status_code == 200 and isinstance(answer, dict) and answer.get("success") is True:
                execution = re.sub(r"[^0-9a-f-]", "", str(answer.get("execution_id", "")))[:36]
                log(f"{what}: sent to Shuffle, execution {execution or '?'}"
                    + (" (second attempt)" if attempt == 2 else ""))
                return True
            problem = f"HTTP {r.status_code}" + ("" if r.status_code != 200 else ", Shuffle said no")
            if r.status_code < 500:
                break                                # a refusal won't change on a retry
        if attempt == 1:
            time.sleep(RETRY_AFTER)
    log(f"{what}: NOT sent to Shuffle ({problem}); replay it later")
    return False


def main():
    if len(sys.argv) < 2:
        log("called without an alert file")
        return 1
    try:
        with open(sys.argv[1]) as f:
            alert = json.load(f)
    except (OSError, ValueError) as e:
        log(f"could not read the alert file ({e.__class__.__name__})")
        return 1
    if not isinstance(alert, dict):
        log("the alert file does not hold a JSON object")
        return 1
    if not in_scope(alert):
        log(f"{describe(alert)}: skipped (not in scope)")
        return 0

    # Background copy: wazuh-integratord deletes the alert file and moves on as soon as this process
    # ends. The alert is already in memory, and the copy lets go of integratord's pipes at once.
    if os.fork() > 0:
        return 0
    os.setsid()
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    try:
        send_alert(alert)
    except Exception as e:                           # never leave a traceback-less silent failure
        log(f"{describe(alert)}: NOT sent, unexpected {e.__class__.__name__}")
    finally:
        os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
