"""IRIS Lab: a minimal Shuffle app for the Mini SOC lab (step 4.6d).

Two actions only:
  find_alert  - find the IRIS alert that custom-iris.py created for one Wazuh alert
  add_comment - add a comment (the enrichment summary) to that alert

Security choices (tools-vm/shuffle/README.md, findings 5 and 6):
  - The API key comes from Shuffle's App auth and is sent only in the
    Authorization header. It is never returned, printed or put in a URL.
  - The IRIS address is fixed in the code, so the key can't be sent anywhere else.
  - TLS is always verified, against IRIS's self-signed certificate, which is
    copied into this image as iris-cert.pem. There is no switch to turn it off.
  - Inputs are validated. Comment text is made inert before it reaches IRIS
    (IRIS has had stored-XSS bugs, and alert data can be attacker-controlled).
  - Errors name only the kind of failure, never request details.
"""
import html
import json
import re

import requests
from shuffle_sdk import AppBase

IRIS_URL = "https://192.168.56.20:9443"
CA_FILE = "/app/iris-cert.pem"
TIMEOUT = 15
MAX_COMMENT = 8000
# A Wazuh alert id looks like 1733241234.12345. IRIS's filter is a substring
# match (LIKE '%ref%'), so the reference is checked here and the result is
# filtered for an exact match below.
REF_PATTERN = re.compile(r"^[0-9]{1,20}(\.[0-9]{1,20})?$")


def _out(data):
    """Shuffle stores what an action returns; return JSON text."""
    return json.dumps(data)


def _safe_text(text):
    """No HTML and no Markdown links or images in what goes to IRIS."""
    text = str(text)[:MAX_COMMENT]
    text = html.escape(text, quote=True)
    return text.replace("[", "(").replace("]", ")")


class IrisLab(AppBase):
    __version__ = "1.0.0"
    app_name = "IRIS Lab"

    def __init__(self, redis, logger, console_logger=None):
        super().__init__(redis, logger, console_logger)

    def _call(self, apikey, method, path, **kwargs):
        """One request to IRIS. Returns (response or None, parsed body or error)."""
        headers = {
            "Authorization": "Bearer " + str(apikey).strip(),
            "Accept": "application/json",
        }
        try:
            r = requests.request(method, IRIS_URL + path, headers=headers,
                                 verify=CA_FILE, timeout=TIMEOUT,
                                 allow_redirects=False, **kwargs)
        except requests.exceptions.SSLError:
            return None, {"success": False, "reason": "TLS check against the IRIS certificate failed"}
        except requests.exceptions.RequestException as e:
            return None, {"success": False, "reason": "request failed: " + type(e).__name__}
        try:
            body = r.json()
        except ValueError:
            body = {}
        return r, body if isinstance(body, dict) else {}

    def find_alert(self, apikey, source_reference):
        ref = str(source_reference).strip()
        if not REF_PATTERN.match(ref):
            return _out({"success": False, "reason": "source_reference must be a Wazuh alert id"})
        r, body = self._call(apikey, "GET", "/alerts/filter", params={
            "source_reference": ref,
            "alert_source": "Wazuh",
            "per_page": 50,
            "fields": "alert_id,alert_source_ref,alert_title",
        })
        if r is None:
            return _out(body)
        alerts = (body.get("data") or {}).get("alerts") or []
        exact = [a.get("alert_id") for a in alerts if a.get("alert_source_ref") == ref]
        found = r.status_code == 200 and len(exact) == 1
        return _out({
            "success": found,
            "status": r.status_code,
            "alert_id": exact[0] if found else None,
            "matches": len(exact),
        })

    def add_comment(self, apikey, alert_id, comment):
        try:
            aid = int(str(alert_id).strip())
        except ValueError:
            return _out({"success": False, "reason": "alert_id must be a number"})
        if aid <= 0:
            return _out({"success": False, "reason": "alert_id must be positive"})
        text = _safe_text(comment)
        if not text.strip():
            return _out({"success": False, "reason": "comment is empty"})
        r, body = self._call(apikey, "POST", "/alerts/%d/comments/add" % aid,
                             json={"comment_text": text})
        if r is None:
            return _out(body)
        data = body.get("data") if isinstance(body.get("data"), dict) else {}
        ok = r.status_code == 200 and body.get("status") == "success"
        return _out({
            "success": ok,
            "status": r.status_code,
            "comment_id": data.get("comment_id") if ok else None,
            "reason": "" if ok else str(body.get("message", ""))[:200],
        })


if __name__ == "__main__":
    IrisLab.run()
