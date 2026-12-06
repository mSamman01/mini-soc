"""Discord Lab: send one message to a Discord channel through a webhook (step 4.6d).

Security choices (tools-vm/shuffle/README.md, findings 5 and 6):
  - The webhook URL contains the webhook's secret token. It comes only from
    Shuffle's App auth, and it is never returned, printed or put in an error.
  - Only https://discord.com/api/webhooks/<id>/<token> URLs are accepted, so
    the token can't be sent to another host.
  - TLS is always verified (Discord has a public certificate).
  - Mentions are switched off, so alert text such as "@everyone" can't ping
    anyone, and Markdown links are broken up.
"""
import json
import re

import requests
from shuffle_sdk import AppBase

WEBHOOK_PATTERN = re.compile(
    r"^https://(discord\.com|discordapp\.com)/api/webhooks/[0-9]{5,25}/[A-Za-z0-9_\-]{20,100}$")
MAX_CONTENT = 1900
TIMEOUT = 15


def _out(data):
    """Shuffle stores what an action returns; return JSON text."""
    return json.dumps(data)


def _safe_text(text):
    """No Markdown links or images in the message."""
    return str(text)[:MAX_CONTENT].replace("[", "(").replace("]", ")")


class DiscordLab(AppBase):
    __version__ = "1.0.0"
    app_name = "Discord Lab"

    def __init__(self, redis, logger, console_logger=None):
        super().__init__(redis, logger, console_logger)

    def send_message(self, webhook_url, content):
        url = str(webhook_url).strip()
        if not WEBHOOK_PATTERN.match(url):
            return _out({"success": False, "reason": "webhook_url must be a https://discord.com/api/webhooks/... URL"})
        text = _safe_text(content)
        if not text.strip():
            return _out({"success": False, "reason": "content is empty"})
        payload = {"content": text, "allowed_mentions": {"parse": []}}
        try:
            # wait=true makes Discord confirm the message and return its id.
            r = requests.post(url, params={"wait": "true"}, json=payload,
                              timeout=TIMEOUT, allow_redirects=False)
        except requests.exceptions.RequestException as e:
            return _out({"success": False, "reason": "request failed: " + type(e).__name__})
        message_id = None
        if r.status_code == 200:
            try:
                message_id = r.json().get("id")
            except ValueError:
                pass
        return _out({"success": r.status_code == 200, "status": r.status_code, "message_id": message_id})


if __name__ == "__main__":
    DiscordLab.run()
