#!/usr/bin/env python3
"""Apply the Mini SOC lab settings to Shuffle v2.3.0's .env file.

Run once on soc-tools, before Shuffle's first start:
    sudo python3 -I /tmp/apply-lab-env.py

What it does, in plain words:
1. Reads /opt/shuffle/.env, the settings file that comes with Shuffle.
2. Changes the settings listed in LAB_SETTINGS to the lab's values.
3. Replaces the example database password that is published in Shuffle's repo with a long
   random one, and fills the empty encryption key with a random one. Both are made here and
   written straight into the file. They are never printed, so a screenshot of the output is safe.
4. Makes the file readable by root only (mode 600) before writing the secrets into it.

Running it a second time is safe: secrets that are already random are kept, because changing
them on a running install would lock Shuffle out of its own database and stored credentials.
To start over from Shuffle's original file: sudo git -C /opt/shuffle checkout -- .env
"""
import os
import re
import secrets
import string
import sys

ENV_FILE = "/opt/shuffle/.env"

# The password in Shuffle's example .env. Anyone can read it on GitHub, so it must not be used.
PUBLISHED_EXAMPLE_PASSWORD = "StrongShufflePassword321!"

# Plain (non-secret) settings: name -> lab value
LAB_SETTINGS = {
    "TZ": "UTC",                                      # was Europe/Amsterdam
    "SSO_REDIRECT_URL": "https://192.168.56.20:3443", # the lab address (HTTPS only)
    "DB_LOCATION": "/opt/shuffle/shuffle-database",   # full path instead of ./shuffle-database
    "SHUFFLE_ORBORUS_EXECUTION_CONCURRENCY": "2",     # was 5: fewer workflow runs at once, less RAM
    "SHUFFLE_APP_REPLICAS": "1",                      # was 3: one copy of each app container
    "SHUFFLE_CHAT_DISABLED": "true",                  # the AI chat feature isn't used in the lab
}

# OpenSearch requires an upper-case letter, a lower-case letter, a digit and a symbol.
# "-" and "." are the only symbols used, because they need no quoting in .env files or URLs.
ALPHABET = string.ascii_letters + string.digits + "-."


def new_password(length=32):
    """A random password that always meets OpenSearch's rules and starts with a letter or digit."""
    while True:
        pw = "".join(secrets.choice(ALPHABET) for _ in range(length))
        if (pw[0].isalnum()
                and any(c.islower() for c in pw)
                and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw)
                and any(c in "-." for c in pw)):
            return pw


def main():
    if os.geteuid() != 0:
        sys.exit("Run with sudo: the file belongs to root.")

    with open(ENV_FILE, encoding="utf-8") as f:
        lines = f.read().splitlines()

    def find(name):
        """Line number of NAME=..., which must appear exactly once."""
        hits = [i for i, line in enumerate(lines) if re.match(re.escape(name) + r"=", line)]
        if len(hits) != 1:
            sys.exit(f"Expected one line starting with {name}= in {ENV_FILE}, found {len(hits)}. Nothing was changed.")
        return hits[0]

    def value(name):
        """The value after NAME=, without quotes or a trailing  # comment."""
        raw = lines[find(name)].split("=", 1)[1].strip()
        if raw.startswith('"'):
            return raw[1:].split('"', 1)[0]
        return raw.split(" #", 1)[0].strip()

    # 1. Plain settings
    report = []
    for name, new in LAB_SETTINGS.items():
        old = value(name)
        lines[find(name)] = f"{name}={new}"
        report.append(f"{name}: {old or '(empty)'} -> {new}")

    # 2. Encryption key for credentials stored in Shuffle (empty in the example file)
    if value("SHUFFLE_ENCRYPTION_MODIFIER"):
        report.append("SHUFFLE_ENCRYPTION_MODIFIER: kept (already set, not shown)")
    else:
        lines[find("SHUFFLE_ENCRYPTION_MODIFIER")] = f'SHUFFLE_ENCRYPTION_MODIFIER="{secrets.token_hex(32)}"'
        report.append("SHUFFLE_ENCRYPTION_MODIFIER: set to 64 random hex characters (not shown)")

    # 3. OpenSearch admin password: the same value in both lines
    current = value("SHUFFLE_OPENSEARCH_PASSWORD")
    if current in ("", PUBLISHED_EXAMPLE_PASSWORD):
        pw = new_password()
        report.append("SHUFFLE_OPENSEARCH_PASSWORD: example password replaced with 32 random characters (not shown)")
    elif len(current) == 32 and all(c in ALPHABET for c in current):
        pw = current
        report.append("SHUFFLE_OPENSEARCH_PASSWORD: kept (already random, not shown)")
    else:
        sys.exit("SHUFFLE_OPENSEARCH_PASSWORD is neither the example nor one this script made. Nothing was changed.")
    lines[find("SHUFFLE_OPENSEARCH_PASSWORD")] = f'SHUFFLE_OPENSEARCH_PASSWORD="{pw}"'
    lines[find("OPENSEARCH_INITIAL_ADMIN_PASSWORD")] = f'OPENSEARCH_INITIAL_ADMIN_PASSWORD="{pw}"'
    report.append("OPENSEARCH_INITIAL_ADMIN_PASSWORD: same value as SHUFFLE_OPENSEARCH_PASSWORD")

    # 4. Root-only first, then write
    os.chown(ENV_FILE, 0, 0)
    os.chmod(ENV_FILE, 0o600)
    with open(ENV_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print("\n".join(report))
    print(f"{ENV_FILE} is now owned by root with mode 600.")


if __name__ == "__main__":
    main()
