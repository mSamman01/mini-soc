"""Wazuh Lab: block one IP on aegis-victim through the Wazuh API (Mini SOC milestone 5).

Two actions:
  check_candidate - read one Wazuh alert and decide whether the analyst should be
                    offered a block, and of which IP. No network calls.
  block_ip        - after the analyst approved in Shuffle: log in to the Wazuh API
                    as shuffle-responder and run minisoc-block600 on agent 002.

Safety choices (docs/m5-response.md):
  - Agent 002 and the command minisoc-block600 are fixed in this file. They are
    not parameters, so no workflow change can aim a block at another machine
    (the laptop is agent 001) or start another response script.
  - Both actions apply the same allowlist. Wazuh's own white_list only covers
    responses that Wazuh starts from a rule, not requests made through its API.
  - One IPv4 address per call, parsed with the ipaddress module. Anything else
    is refused before any request is made.
  - The Wazuh API's certificate is pinned by its SHA-256 fingerprint. It is
    self-signed and only names DNS:localhost, so the normal check against
    192.168.56.105 can't work; the pin accepts that one certificate and no other.
  - The username and password come from Shuffle's App auth only and are sent
    once, to /security/user/authenticate. The token stays in memory. Nothing
    this app returns or logs contains the password, the token or raw API text.
  - The alert is only ever parsed as JSON data, never run or pasted into code.
"""
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone

import requests
import urllib3
from requests.adapters import HTTPAdapter
from shuffle_sdk import AppBase

WAZUH_API = "https://192.168.56.105:55000"
# SHA-256 of the Wazuh API certificate (CN=wazuh.com, SAN DNS:localhost, valid until
# 2027-09-30), read on the manager on 2026-12-07 and checked again from soc-tools
# before this app was built. When Wazuh renews that certificate, update the pin.
WAZUH_API_PIN = "9A8AAC30CED9D27D91B012E067C5C37AFDF3929B471CE8E84F4D66E35A78DB15"
AGENT_ID = "002"                # aegis-victim: the only machine a block may run on
COMMAND = "minisoc-block600"    # firewall-drop with a 600 s timeout (ossec.conf, milestone 5)
BLOCK_SECONDS = 600
TIMEOUT = 15                    # seconds per request

LAB_NET = ipaddress.ip_network("192.168.56.0/24")
ALLOWLIST = (                   # never blocked; the same list as Wazuh's white_list
    ipaddress.ip_network("192.168.56.1/32"),    # the laptop
    ipaddress.ip_network("192.168.56.20/32"),   # soc-tools
    ipaddress.ip_network("192.168.56.30/32"),   # aegis-victim itself
    ipaddress.ip_network("192.168.56.105/32"),  # Wazuh-SOC
    ipaddress.ip_network("10.0.2.0/24"),        # VirtualBox NAT
)
OFFER_SLICE_MINUTES = 10        # one block offer per IP per 10-minute slice of alert time

SRC_FIELDS = (("data", "srcip"), ("data", "src_ip"), ("data", "flow", "src_ip"))
DST_FIELDS = (("data", "dstip"), ("data", "dest_ip"), ("data", "flow", "dest_ip"))
WAZUH_ID = re.compile(r"^[0-9]{1,20}(\.[0-9]{1,20})?$")
RULE_ID = re.compile(r"^[0-9]{1,10}$")
MAX_INPUT = 512 * 1024          # characters; a Wazuh alert is a few KB

WAZUH_ERRORS = {                # Wazuh API error codes, in plain words
    1650: "the API refused the command name",
    1652: "the command is not in ar.conf",
    1701: "agent 002 does not exist",
    1707: "agent 002 is not connected (is aegis-victim running?)",
    1750: "active response is disabled on agent 002",
    4000: "permission denied for this account",
}

# verify=False below is not "no checking": the pin replaces the CA check, and it is
# stricter (one exact certificate). Silence the warning that verify=False prints.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class _PinnedAdapter(HTTPAdapter):
    """Every HTTPS connection through this adapter must present the pinned certificate."""

    def init_poolmanager(self, *args, **kwargs):
        kwargs["assert_fingerprint"] = WAZUH_API_PIN
        return super().init_poolmanager(*args, **kwargs)


def _out(data):
    """Shuffle stores what an action returns; return JSON text."""
    return json.dumps(data)


def _get(obj, path):
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _ipv4(value):
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return ip if ip.version == 4 else None


def _why_not(ip):
    """None if this IP may be blocked on the victim, otherwise the reason it may not."""
    if any(ip in net for net in ALLOWLIST):
        return "on the allowlist"
    if ip in (LAB_NET.network_address, LAB_NET.broadcast_address):
        return "the lab network's own address"
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        return "not a normal host address"
    if ip in LAB_NET or ip.is_global:
        return None
    return "a private address outside the lab network"


def _slice(timestamp):
    """The 10-minute slice of the alert's own time, e.g. 2026-12-07T14:50Z.
    The alert's time, not now: replayed alerts then fall in the same slice as live ones."""
    try:
        t = datetime.strptime(str(timestamp), "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(timezone.utc)
    except ValueError:
        t = datetime.now(timezone.utc)
    t = t.replace(minute=t.minute - t.minute % OFFER_SLICE_MINUTES, second=0, microsecond=0)
    return t.strftime("%Y-%m-%dT%H:%MZ")


def _note(items, text):
    if text not in items and len(items) < 10:
        items.append(text)


class WazuhLab(AppBase):
    __version__ = "1.0.0"
    app_name = "Wazuh Lab"

    def __init__(self, redis, logger, console_logger=None):
        super().__init__(redis, logger, console_logger)

    def check_candidate(self, alert, username=None, password=None):
        # Shuffle hands every action of an app with App auth the credentials.
        # This action never uses them.
        no = {"offer": False, "ip": "", "dedup_value": ""}
        raw = alert if isinstance(alert, str) else json.dumps(alert)
        if len(raw) > MAX_INPUT:
            return _out(dict(no, reason="alert is too large"))
        try:
            data = json.loads(raw)
        except ValueError:
            return _out(dict(no, reason="alert is not valid JSON"))
        # Wazuh's built-in Shuffle integration wraps the alert in all_fields
        if isinstance(data, dict) and isinstance(data.get("all_fields"), dict):
            data = data["all_fields"]
        if not isinstance(data, dict) or not isinstance(data.get("rule"), dict):
            return _out(dict(no, reason="not a Wazuh alert (no rule)"))

        wazuh_id = str(data.get("id", "")).strip()
        rule_id = str(data["rule"].get("id", "")).strip()
        info = {
            "wazuh_id": wazuh_id if WAZUH_ID.match(wazuh_id) else "",
            "rule_id": rule_id if RULE_ID.match(rule_id) else "",
        }
        agent = data.get("agent") if isinstance(data.get("agent"), dict) else {}
        if str(agent.get("id", "")).strip() != AGENT_ID:
            return _out(dict(no, reason="the alert is not from agent 002 (aegis-victim)", **info))

        # The first source, then destination, IP that may be blocked. On aegis-victim the
        # victim's own address is allowlisted, so for its outgoing connections (to a
        # malicious IP, or a reverse shell) the other side is chosen.
        agent_ip = _ipv4(agent.get("ip"))
        skipped = []
        for path in SRC_FIELDS + DST_FIELDS:
            ip = _ipv4(_get(data, path))
            if ip is None or ip == agent_ip:
                continue
            why = _why_not(ip)
            if why:
                _note(skipped, "%s: %s" % (ip, why))
                continue
            return _out(dict(info, offer=True, ip=str(ip), reason="",
                             side="source" if path in SRC_FIELDS else "destination",
                             dedup_value="%s|%s" % (ip, _slice(data.get("timestamp"))),
                             skipped=skipped))
        return _out(dict(no, reason="no IP in this alert may be blocked", skipped=skipped, **info))

    def block_ip(self, username, password, ip, wazuh_id=""):
        now = datetime.now(timezone.utc)
        result = {
            "success": False, "ip": "", "agent": AGENT_ID, "command": COMMAND,
            "requested_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lifts_at": (now + timedelta(seconds=BLOCK_SECONDS)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": 0, "failed_codes": [], "reason": "",
        }
        addr = _ipv4(ip)
        if addr is None:
            result["reason"] = "refused: ip must be one IPv4 address"
            return _out(result)
        result["ip"] = str(addr)
        why = _why_not(addr)
        if why:
            result["reason"] = "refused: %s is %s" % (addr, why)
            return _out(result)

        alert = {"data": {"srcip": str(addr)}}
        ref = str(wazuh_id).strip()
        if WAZUH_ID.match(ref):
            alert["id"] = ref   # the victim's active-responses.log then names the alert

        session = requests.Session()
        session.mount(WAZUH_API, _PinnedAdapter())
        try:
            r = session.post(WAZUH_API + "/security/user/authenticate",
                             auth=(str(username), str(password)),
                             verify=False, timeout=TIMEOUT, allow_redirects=False)
            if r.status_code != 200:
                result["status"] = r.status_code
                result["reason"] = ("login refused (check the App auth)" if r.status_code == 401
                                    else "login failed")
                return _out(result)
            try:
                token = ((r.json() or {}).get("data") or {}).get("token") or ""
            except ValueError:
                token = ""
            if not token:
                result["reason"] = "login gave no token"
                return _out(result)

            r = session.put(WAZUH_API + "/active-response", params={"agents_list": AGENT_ID},
                            headers={"Authorization": "Bearer " + token},
                            json={"command": COMMAND, "alert": alert},
                            verify=False, timeout=TIMEOUT, allow_redirects=False)
            token = ""
        except requests.exceptions.SSLError:
            result["reason"] = "TLS check failed: the Wazuh API did not show the pinned certificate"
            return _out(result)
        except requests.exceptions.RequestException as e:
            result["reason"] = "request failed: " + type(e).__name__
            return _out(result)
        finally:
            session.close()

        result["status"] = r.status_code
        try:
            body = r.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        data = body.get("data") if isinstance(body.get("data"), dict) else {}
        affected = [str(a) for a in (data.get("affected_items") or [])][:5]
        codes = []
        for item in (data.get("failed_items") or [])[:5]:
            code = _get(item, ("error", "code"))
            if isinstance(code, int):
                codes.append(code)
        if isinstance(body.get("error"), int) and body["error"] in WAZUH_ERRORS:
            codes.append(body["error"])    # e.g. a 403 answer carries its code here
        result["failed_codes"] = codes
        result["success"] = r.status_code == 200 and affected == [AGENT_ID] and not codes
        if not result["success"]:
            words = [WAZUH_ERRORS.get(c, "Wazuh error %d" % c) for c in codes]
            result["reason"] = "; ".join(words) or "the API did not confirm the block"
        return _out(result)


if __name__ == "__main__":
    WazuhLab.run()
