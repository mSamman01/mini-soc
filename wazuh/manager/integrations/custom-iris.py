#!/var/ossec/framework/python/bin/python3
"""custom-iris.py: send Wazuh alerts to DFIR-IRIS as IRIS alerts (Mini SOC lab, milestone 3).

wazuh-integratord runs this for every alert at or above the <level> set in ossec.conf, with the path
of a file that holds the alert as JSON. The script decides whether the alert belongs in IRIS, builds
an IRIS alert from it, and posts it to IRIS's API with the restricted service account wazuh-integration.
"""
import ipaddress
import json
import re
import sys
from datetime import datetime, timezone

import requests

IRIS_ALERTS_API = "https://192.168.56.20:9443/alerts/add"
API_KEY_FILE = "/etc/minisoc/iris-api.key"   # root:wazuh 640: API key of the IRIS service account
IRIS_CERT = "/etc/minisoc/iris-cert.pem"     # IRIS's self-signed certificate; TLS is verified against it
MISP_LIST = "/var/ossec/etc/lists/misp-ip"   # Wazuh CDB list built from MISP (milestone 2)
LOG_FILE = "/var/ossec/logs/integrations.log"
DASHBOARD = "https://192.168.56.105/app/threat-hunting"

# Which alerts go to IRIS (decision 2026-11-30): level 10 and up from the lab machines, plus every
# MISP match. The laptop (agent 001) is left out until its noisy Sysmon rules are tuned.
MIN_LEVEL = 10
LAB_AGENTS = {"000", "002", "003"}           # wazuh-manager, aegis-victim, soc-tools

# IRIS IDs, read from IRIS's API on 2026-11-30 (not in a natural order: Medium is 1)
CUSTOMER_ID = 1                              # IrisInitialClient
STATUS_NEW = 2
SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL = 1, 5, 6
IOC_IP_SRC, IOC_IP_DST = 79, 77
TLP_AMBER = 2
ASSET_LINUX_SERVER, ASSET_WINDOWS_COMPUTER = 3, 9


def log(message):
    with open(LOG_FILE, "a") as f:
        f.write(f"{datetime.now():%Y/%m/%d %H:%M:%S} custom-iris: {message}\n")


def severity(level):
    if level >= 15:
        return SEV_CRITICAL
    if level >= 12:
        return SEV_HIGH
    return SEV_MEDIUM


def valid_ip(value):
    """The value if it is a real IP address, otherwise None: only clean values go into IRIS fields."""
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def clean_name(value):
    """Only letters, digits, dots, dashes and underscores, at most 64 characters: safe for IRIS fields."""
    return re.sub(r"[^A-Za-z0-9._-]", "", str(value))[:64]


def misp_list():
    """IPs and trailing-dot prefixes from Wazuh's MISP list ('1.2.3.4:misp' or '1.2.3.:misp')."""
    exact, prefixes = set(), []
    try:
        with open(MISP_LIST) as f:
            for line in f:
                key = line.strip().rsplit(":", 1)[0]
                if key.endswith("."):
                    prefixes.append(key)
                elif key:
                    exact.add(key)
    except OSError as e:
        log(f"cannot read the MISP list: {e}")
    return exact, prefixes


def main():
    with open(sys.argv[1]) as f:
        alert = json.load(f)

    rule = alert.get("rule", {})
    level = int(rule.get("level", 0))
    agent = alert.get("agent", {})
    agent_id = str(agent.get("id", "000"))
    groups = rule.get("groups", [])
    is_misp = "misp" in groups

    if level < MIN_LEVEL or (agent_id not in LAB_AGENTS and not is_misp):
        log(f"skipped rule {rule.get('id')} level {level} agent {agent_id} (not in scope)")
        return 0

    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    suricata = data.get("alert") if isinstance(data.get("alert"), dict) else {}
    # Suricata records name the IPs src_ip/dest_ip; Wazuh's own decoders (sshd, syslog) use srcip/dstip
    src = valid_ip(data.get("src_ip")) or valid_ip(data.get("srcip"))
    dst = valid_ip(data.get("dest_ip")) or valid_ip(data.get("dstip"))
    agent_name = clean_name(agent.get("name", "unknown")) or "unknown"

    # IOCs: only the IPs that are on the MISP list
    iocs = []
    if is_misp:
        exact, prefixes = misp_list()
        for ip, type_id, side in ((src, IOC_IP_SRC, "Source"), (dst, IOC_IP_DST, "Destination")):
            if ip and (ip in exact or any(ip.startswith(p) for p in prefixes)):
                iocs.append({"ioc_value": ip, "ioc_type_id": type_id, "ioc_tlp_id": TLP_AMBER,
                             "ioc_description": f"{side} IP on the MISP indicator list (Wazuh list etc/lists/misp-ip)",
                             "ioc_tags": "misp"})

    # Asset: the machine whose agent reported the event
    asset = {"asset_name": agent_name,
             "asset_type_id": ASSET_WINDOWS_COMPUTER if agent_id == "001" else ASSET_LINUX_SERVER,
             "asset_description": f"Wazuh agent {agent_id}",
             "asset_tags": "wazuh-agent"}
    if valid_ip(agent.get("ip")):
        asset["asset_ip"] = valid_ip(agent.get("ip"))

    lines = [f"Wazuh rule {rule.get('id')} (level {level}) on {agent_name} (agent {agent_id}).",
             f"Rule groups: {', '.join(groups)}."]
    if data.get("event_type") and (src or dst):        # a Suricata record
        lines.append(f"Traffic: {src}:{data.get('src_port', '')} -> {dst}:{data.get('dest_port', '')} "
                     f"({data.get('proto', '')}, Suricata {data.get('event_type', '')}, flow {data.get('flow_id', '')}).")
    elif src or dst:                                     # a log line decoded by Wazuh, such as sshd
        user = clean_name(data.get("dstuser", ""))       # attacker-chosen in failed logins: cleaned
        parts = [f"source IP {src}" if src else "", f"destination IP {dst}" if dst else "",
                 f"user {user}" if user else ""]
        lines.append("From the log: " + ", ".join(x for x in parts if x) + ".")
    if suricata.get("signature"):
        lines.append(f"Suricata signature: {suricata.get('signature')}.")
    lines.append(f"Wazuh alert ID {alert.get('id', '')}. The full Wazuh alert is under Source content.")

    try:
        event_time = datetime.strptime(alert.get("timestamp"), "%Y-%m-%dT%H:%M:%S.%f%z")
    except (TypeError, ValueError):
        event_time = datetime.now(timezone.utc)
    event_time = event_time.astimezone(timezone.utc).replace(tzinfo=None).isoformat()

    tags = ["wazuh", f"rule-{rule.get('id')}", f"level-{level}"] + (["misp"] if is_misp else [])
    payload = {
        "alert_title": str(rule.get("description", "Wazuh alert"))[:200],
        "alert_description": "\n".join(lines),
        "alert_source": "Wazuh",
        "alert_source_ref": str(alert.get("id", "")),
        "alert_source_link": DASHBOARD,
        "alert_source_content": alert,
        "alert_source_event_time": event_time,
        "alert_severity_id": severity(level),
        "alert_status_id": STATUS_NEW,
        "alert_customer_id": CUSTOMER_ID,
        "alert_tags": ",".join(tags),
        "alert_iocs": iocs,
        "alert_assets": [asset],
    }

    with open(API_KEY_FILE) as f:
        api_key = f.read().strip()
    try:
        r = requests.post(IRIS_ALERTS_API, json=payload, verify=IRIS_CERT, timeout=15,
                          headers={"Authorization": f"Bearer {api_key}"})
    except requests.RequestException as e:
        log(f"rule {rule.get('id')} alert {alert.get('id')}: IRIS not reachable ({e.__class__.__name__})")
        return 1
    if r.ok:
        log(f"rule {rule.get('id')} level {level} agent {agent_id} -> IRIS alert {r.json().get('data', {}).get('alert_id')}")
        return 0
    log(f"rule {rule.get('id')} alert {alert.get('id')}: IRIS answered HTTP {r.status_code}: {r.text[:300]}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
