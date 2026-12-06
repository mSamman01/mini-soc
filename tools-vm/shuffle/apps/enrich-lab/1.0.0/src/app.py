"""Enrich Lab: a minimal Shuffle app for the Mini SOC lab (step 4.6e).

Two actions:
  parse_alert - read one Wazuh alert and decide what may be enriched where
  summarize   - turn the lookup results into one IRIS comment and one Discord
                message, with an assessment (high, medium, low, none)

Security choices (tools-vm/shuffle/README.md, findings 5 to 7):
  - The alert arrives as a parameter and is only ever parsed as JSON data.
    It is never put into code (unlike Shuffle Tools' Execute Python, where
    $exec is pasted into the script), so attacker-chosen text such as SSH
    usernames, user agents or URLs can't run.
  - IOCs come only from known alert fields, never from free text such as
    full_log, and every value is validated (ipaddress, hex length, a strict
    domain pattern). So the IOC fields of the result can only hold a real
    IP address, hash or domain name.
  - Private and reserved IPs are never offered for public lookups: they go
    to MISP only. The agent's own IP is never an indicator.
  - At most one public IP, one hash and one domain per alert are offered to
    VirusTotal (free tier: 4 lookups a minute); the rest is listed only.
  - summarize reads only a few named fields from each lookup result and
    shortens and cleans every outside string (AS owner, ISP, registrar ...),
    because those values come from third parties.
  - No network calls, no secrets, no authentication.
"""
import ipaddress
import json
import re
from datetime import datetime, timezone

from shuffle_sdk import AppBase

MAX_INPUT = 512 * 1024  # characters; a Wazuh alert is a few KB
MAX_TITLE = 200
WAZUH_ID = re.compile(r"^[0-9]{1,20}(\.[0-9]{1,20})?$")
AGENT_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
RULE_ID = re.compile(r"^[0-9]{1,10}$")
HEX = re.compile(r"^[0-9a-fA-F]+$")
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
HASH_PREFERENCE = ("sha256", "sha1", "md5")
EMPTY_FILE_HASHES = {  # hashes of a zero-byte file: looking them up tells nothing
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}
DOMAIN = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
INTERNAL_SUFFIXES = (".local", ".lan", ".internal", ".home.arpa", ".test",
                     ".invalid", ".localhost", ".arpa", ".localdomain")

# Source fields come first, so a public source IP gets the one lookup slot.
IP_FIELDS = (
    ("data", "srcip"), ("data", "src_ip"), ("data", "flow", "src_ip"),
    ("data", "win", "eventdata", "sourceIp"),
    ("data", "dstip"), ("data", "dest_ip"), ("data", "flow", "dest_ip"),
    ("data", "win", "eventdata", "destinationIp"),
)
HASH_FIELDS = (
    (("syscheck", "sha256_after"), "sha256"), (("syscheck", "sha1_after"), "sha1"),
    (("syscheck", "md5_after"), "md5"),
    (("data", "fileinfo", "sha256"), "sha256"), (("data", "fileinfo", "sha1"), "sha1"),
    (("data", "fileinfo", "md5"), "md5"),
)
SYSMON_HASHES = ("data", "win", "eventdata", "hashes")  # "SHA1=...,MD5=...,SHA256=..."
DOMAIN_FIELDS = (
    ("data", "http", "hostname"), ("data", "tls", "sni"),
    ("data", "dns", "rrname"),                     # Suricata EVE DNS v2 record
    ("data", "win", "eventdata", "queryName"),     # Sysmon event 22
)
DNS_LISTS = (("data", "dns", "queries"), ("data", "dns", "query"))  # EVE DNS v3, v2 alert


def _out(data):
    """Shuffle stores what an action returns; return JSON text."""
    return json.dumps(data)


def _fail(reason):
    return _out({"success": False, "reason": reason})


def _get(obj, path):
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _ip(value):
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def _hash(value, kind):
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    if len(value) != HASH_LENGTHS[kind] or not HEX.match(value) or value in EMPTY_FILE_HASHES:
        return None
    return value


def _domain(value):
    if not isinstance(value, str):
        return None
    value = value.strip().lower().rstrip(".")
    if not DOMAIN.match(value) or value.endswith(INTERNAL_SUFFIXES):
        return None
    return value


def _text(value, limit):
    """Free text for display: no control characters, and no '$', so Shuffle
    can never read it as a reference such as $exec."""
    text = "".join(c if c.isprintable() else " " for c in str(value))[:limit]
    return text.replace("$", "＄")


def _add(items, value):
    if value is not None and value not in items:
        items.append(value)


def _yes(flag):
    return "yes" if flag else "no"


# ---------------------------------------------------------------- summarize --
# Thresholds (one place, so a reviewer can see and change them):
#   VirusTotal, files:          5+ engines malicious = strong, 1-4 = weak
#   VirusTotal, IPs and domains: 5+ = strong, 2-4 = weak; a single detection
#                               counts only if the reputation is negative
#   AbuseIPDB:                  confidence 75+ = strong, 25-74 = weak
#   MISP match in the Wazuh rule (group "misp") = strong
# Assessment: any strong signal = high, any weak = medium, lookups clean = low,
# nothing to look up and no MISP match = none.
VT_STRONG = 5
ABUSE_STRONG = 75
ABUSE_WEAK = 25
SKIP_MARK = "branch's conditions"   # Shuffle's note on a skipped node
LEVEL_NAMES = {2: "high", 1: "medium", 0: "low"}
MAX_DISCORD = 1800


def _load(value):
    """A previous node's result as a dict, or None if it didn't run."""
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text.startswith("$"):
        return None          # empty, or a reference Shuffle couldn't fill
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if isinstance(data, list) and len(data) == 1:
        data = data[0]
    return data if isinstance(data, dict) else None


def _skipped(result):
    return (isinstance(result, dict) and result.get("success") is False
            and SKIP_MARK in str(result.get("reason", "")))


def _num(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _short(value, limit=60):
    return _text(value, limit).strip() or "?"


def _date(epoch):
    try:
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OverflowError, OSError):
        return "?"


def _http(result):
    """(status, body) of a lookup result; status -1 if there is none."""
    if not isinstance(result, dict):
        return -1, {}
    body = result.get("body") if isinstance(result.get("body"), dict) else {}
    return _num(result.get("status"), -1), body


def _failed(source, status):
    if status == 404:
        return source + ": no record (never seen)"
    if status == 429:
        return source + ": rate limit reached, not checked"
    if status in (401, 403):
        return source + ": key refused (status %d)" % status
    if status < 0:
        return source + ": no answer"
    return source + ": error (status %d)" % status


def _vt(result, kind):
    """One VirusTotal result as (text, level, ok). level: 0 none, 1 weak, 2 strong."""
    status, body = _http(result)
    if status != 200:
        # an unknown file or domain is information, not a failure
        return _failed("VirusTotal", status), 0, status == 404
    attrs = (body.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    mal = _num(stats.get("malicious"))
    sus = _num(stats.get("suspicious"))
    total = sum(_num(v) for v in stats.values()) if isinstance(stats, dict) else 0
    rep = _num(attrs.get("reputation"))
    text = "VirusTotal: %d/%d engines malicious" % (mal, total)
    if sus:
        text += ", %d suspicious" % sus
    if kind == "file":
        level = 2 if mal >= VT_STRONG else (1 if mal >= 1 else 0)
        name = attrs.get("meaningful_name") or ""
        label = ((attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")) or ""
        if label:
            text += ", label " + _short(label, 50)
        if name:
            text += ", name " + _short(name, 50)
        text += ", %s bytes" % _num(attrs.get("size"), 0)
    else:
        text += ", reputation %+d" % rep
        if mal >= VT_STRONG:
            level = 2
        elif mal >= 2 or (mal == 1 and rep < 0) or sus >= 3:
            level = 1
        else:
            level = 0
        if kind == "ip":
            owner = attrs.get("as_owner")
            if owner:
                text += ", owner %s (AS%s, %s)" % (_short(owner, 50), _num(attrs.get("asn"), 0),
                                                   _short(attrs.get("country", "?"), 3))
        else:
            reg = attrs.get("registrar")
            if reg:
                text += ", registrar " + _short(reg, 50)
            if attrs.get("creation_date"):
                text += ", created " + _date(attrs.get("creation_date"))
        if mal == 1 and level == 0:
            text += ": one detection with a positive reputation, treated as noise"
    return text, level, True


def _abuse(result):
    status, body = _http(result)
    if status != 200:
        return _failed("AbuseIPDB", status), 0, False
    d = body.get("data") or {}
    score = _num(d.get("abuseConfidenceScore"))
    level = 2 if score >= ABUSE_STRONG else (1 if score >= ABUSE_WEAK else 0)
    text = "AbuseIPDB: confidence %d/100" % score
    if d.get("isWhitelisted") is True:
        text += ", whitelisted"
    text += ", %d reports from %d users" % (_num(d.get("totalReports")), _num(d.get("numDistinctUsers")))
    for key in ("usageType", "isp"):
        if d.get(key):
            text += ", " + _short(d.get(key), 50)
    if d.get("isTor") is True:
        text += ", Tor exit node"
    return text, level, True


def _misp_live(result):
    """The live MISP check, if a MISP node ran. Returns (text, level, ran)."""
    if result is None or _skipped(result):
        return "live check not run", 0, False
    status, body = _http(result)
    if status != 200:
        return _failed("live check", status), 0, False
    response = body.get("response") if isinstance(body.get("response"), dict) else body
    attrs = response.get("Attribute") if isinstance(response, dict) else None
    if not isinstance(attrs, list) or not attrs:
        return "live check: no match", 0, True
    hits = []
    for a in attrs[:5]:
        if isinstance(a, dict):
            hits.append("%s (event %s)" % (_short(a.get("value"), 70), _num(a.get("event_id"), 0)))
    return "live check: %d match(es): %s" % (len(attrs), "; ".join(hits)), 2, True


class EnrichLab(AppBase):
    __version__ = "1.0.0"
    app_name = "Enrich Lab"

    def __init__(self, redis, logger, console_logger=None):
        super().__init__(redis, logger, console_logger)

    def parse_alert(self, alert):
        raw = alert if isinstance(alert, str) else json.dumps(alert)
        if len(raw) > MAX_INPUT:
            return _fail("alert is too large")
        try:
            data = json.loads(raw)
        except ValueError:
            return _fail("alert is not valid JSON")
        # Wazuh's built-in Shuffle integration wraps the alert in all_fields
        if isinstance(data, dict) and isinstance(data.get("all_fields"), dict):
            data = data["all_fields"]
        if not isinstance(data, dict) or not isinstance(data.get("rule"), dict):
            return _fail("not a Wazuh alert (no rule)")

        rule = data["rule"]
        agent = data.get("agent") if isinstance(data.get("agent"), dict) else {}
        agent_ip = _ip(agent.get("ip"))

        # IPs: public ones may go to VirusTotal and AbuseIPDB, the rest to MISP only
        public_ips, lab_ips = [], []
        for path in IP_FIELDS:
            ip = _ip(_get(data, path))
            if ip is None or ip == agent_ip:
                continue
            if ip.is_global:
                _add(public_ips, str(ip))
            elif not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local):
                _add(lab_ips, str(ip))

        # Hashes of the one file an alert is about: keep the strongest type
        hashes = {}
        for path, kind in HASH_FIELDS:
            value = _hash(_get(data, path), kind)
            if value and kind not in hashes:
                hashes[kind] = value
        sysmon = _get(data, SYSMON_HASHES)
        if isinstance(sysmon, str):
            for part in sysmon.split(","):
                kind, _, value = part.partition("=")
                kind = kind.strip().lower()
                if kind in HASH_LENGTHS and kind not in hashes:
                    value = _hash(value, kind)
                    if value:
                        hashes[kind] = value
        hash_kind = next((k for k in HASH_PREFERENCE if k in hashes), "")

        # Domains
        domains = []
        for path in DOMAIN_FIELDS:
            _add(domains, _domain(_get(data, path)))
        for path in DNS_LISTS:
            entries = _get(data, path)
            if isinstance(entries, list):
                for entry in entries[:20]:
                    if isinstance(entry, dict):
                        _add(domains, _domain(entry.get("rrname")))

        public_ip = public_ips[0] if public_ips else ""
        file_hash = hashes.get(hash_kind, "")
        domain = domains[0] if domains else ""
        not_looked_up = public_ips[1:] + domains[1:]

        # MISP is local and has no rate limit: it gets every IOC found
        misp_values = lab_ips + public_ips + [hashes[k] for k in HASH_PREFERENCE if k in hashes] + domains

        wazuh_id = str(data.get("id", "")).strip()
        level = rule.get("level")
        groups = rule.get("groups") if isinstance(rule.get("groups"), list) else []
        rule_id = str(rule.get("id", "")).strip()
        agent_name = str(agent.get("name", "")).strip()

        return _out({
            "success": True,
            "reason": "",
            "wazuh_id": wazuh_id if WAZUH_ID.match(wazuh_id) else "",
            "iris_lookup": _yes(WAZUH_ID.match(wazuh_id)),
            "rule_id": rule_id if RULE_ID.match(rule_id) else "",
            "rule_level": level if isinstance(level, int) and 0 <= level <= 16 else -1,
            "agent_name": agent_name if AGENT_NAME.match(agent_name) else "unknown",
            "title": _text(rule.get("description", ""), MAX_TITLE),
            "misp_rule_match": _yes("misp" in groups),
            "public_ip": public_ip,
            "lookup_ip": _yes(public_ip),
            "hash": file_hash,
            "hash_type": hash_kind,
            "lookup_hash": _yes(file_hash),
            "domain": domain,
            "lookup_domain": _yes(domain),
            "lab_ips": lab_ips,
            "misp_values": misp_values,
            "misp_check": _yes(misp_values),
            "misp_query": json.dumps({"returnFormat": "json", "value": misp_values, "limit": 50}),
            "not_looked_up": not_looked_up,
            "input_dollar_signs": raw.count("$"),
        })


    def summarize(self, parse, vt_ip="", abuse_ip="", vt_hash="", vt_domain="", misp=""):
        p = _load(parse)
        if not p or p.get("success") is not True:
            return _fail("parse result missing or failed")
        blocks, signals, complete = [], [], True

        def lookup(flag, label, value, results):
            nonlocal complete
            if p.get(flag) != "yes":
                return
            items = []
            for source, result, fn in results:
                result = _load(result)
                if result is None or _skipped(result):
                    items.append("%s: no result" % source)
                    complete = False
                    continue
                text, level, ok = fn(result)
                items.append(text)
                complete = complete and ok
                if level:
                    signals.append(level)
            blocks.append(("%s %s" % (label, _short(value, 70)), items))

        lookup("lookup_ip", "IP", p.get("public_ip", ""),
               [("VirusTotal", vt_ip, lambda r: _vt(r, "ip")), ("AbuseIPDB", abuse_ip, _abuse)])
        lookup("lookup_hash", "File %s" % (p.get("hash_type") or "hash").upper(), p.get("hash", ""),
               [("VirusTotal", vt_hash, lambda r: _vt(r, "file"))])
        lookup("lookup_domain", "Domain", p.get("domain", ""),
               [("VirusTotal", vt_domain, lambda r: _vt(r, "domain"))])

        misp_text, misp_level, misp_ran = _misp_live(_load(misp))
        if p.get("misp_check") == "yes" and not misp_ran:
            complete = False  # the live MISP check was due but gave no answer
        if p.get("misp_rule_match") == "yes":
            signals.append(2)
            misp_line = "MISP: the Wazuh rule matched a MISP indicator; " + misp_text
        else:
            misp_line = "MISP: no indicator match in the Wazuh rule; " + misp_text
        if misp_level:
            signals.append(misp_level)

        looked_up = bool(blocks)
        if signals:
            assessment = LEVEL_NAMES[max(signals)]
        elif looked_up:
            assessment = "low"
        else:
            assessment = "none"
        why = {"high": "strong signal", "medium": "weak signal, worth a look",
               "low": "lookups found nothing notable", "none": "nothing to enrich"}[assessment]
        if not complete:
            why += "; some lookups gave no answer"

        title = _short(p.get("title"), 120)
        header = "%s | rule %s, level %s | agent %s | Wazuh id %s" % (
            title, p.get("rule_id") or "?", p.get("rule_level"), p.get("agent_name") or "?",
            p.get("wazuh_id") or "?")
        extra = []
        if p.get("lab_ips"):
            extra.append("Lab IPs (MISP only): " + ", ".join(_short(i, 45) for i in p["lab_ips"][:10]))
        if p.get("not_looked_up"):
            extra.append("Not looked up (one of each type per alert): " +
                         ", ".join(_short(i, 70) for i in p["not_looked_up"][:10]))
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        # IRIS shows comments as Markdown, where a single line break is not a
        # break: paragraphs are separated by a blank line, sources are a list.
        paragraphs = ["Mini SOC enrichment (Shuffle workflow minisoc-enrich), " + now,
                      "Alert: " + header,
                      "Assessment: **%s** (%s)" % (assessment.upper(), why)]
        for title_line, items in blocks:
            paragraphs.append(title_line + "\n\n" + "\n".join("- " + i for i in items))
        if not blocks:
            paragraphs.append("No public IP, file hash or domain in this alert.")
        paragraphs.append(misp_line)
        paragraphs.extend(extra)
        comment = "\n\n".join(paragraphs)

        # Discord keeps single line breaks.
        discord_lines = ["%s | %s" % (assessment.upper(), header)]
        for title_line, items in blocks:
            discord_lines.append(title_line)
            discord_lines.extend("    " + i for i in items)
        discord_lines.append(misp_line)
        discord_lines.extend(extra)
        discord = "\n".join(discord_lines)
        if len(discord) > MAX_DISCORD:
            discord = discord[:MAX_DISCORD - 20] + "\n(cut, see IRIS)"

        return _out({
            "success": True,
            "reason": "",
            "assessment": assessment,
            "complete": _yes(complete),
            "comment": comment,
            "discord": discord,
        })


if __name__ == "__main__":
    EnrichLab.run()
