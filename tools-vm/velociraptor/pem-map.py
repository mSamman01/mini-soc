#!/usr/bin/env python3
"""Mini SOC, milestone 6 (read-only).

For each Velociraptor config file given on the command line, list every field
that holds a PEM block (certificate, public key or private key) and identify
each block by a short ID: the first 16 hex characters of the SHA-256 of its
PUBLIC key. A private key and its certificate get the same ID, so the IDs show
which fields share a key pair. The script never prints a key or certificate.
"""
import hashlib
import re
import subprocess
import sys

import yaml

PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.S)


def openssl(args, data):
    return subprocess.run(["openssl"] + args, input=data, capture_output=True).stdout


def public_key_id(kind, block):
    data = block.encode()
    if "PRIVATE KEY" in kind:
        der = openssl(["pkey", "-pubout", "-outform", "DER"], data)
    elif "CERTIFICATE" in kind:
        pub = openssl(["x509", "-noout", "-pubkey"], data)
        der = openssl(["pkey", "-pubin", "-outform", "DER"], pub)
    elif "PUBLIC KEY" in kind:
        der = openssl(["pkey", "-pubin", "-outform", "DER"], data)
    else:
        der = b""
    return hashlib.sha256(der).hexdigest()[:16] if der else "unreadable"


def walk(obj, path, found):
    if isinstance(obj, dict):
        for key, value in obj.items():
            walk(value, path + "." + str(key), found)
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            walk(value, path + "[" + str(i) + "]", found)
    elif isinstance(obj, str) and "-----BEGIN" in obj:
        for match in PEM.finditer(obj):
            found.append((path, match.group(1), match.group(0)))


for name in sys.argv[1:]:
    with open(name) as f:
        config = yaml.safe_load(f)
    found = []
    walk(config, "", found)
    print("=== " + name)
    for path, kind, block in found:
        print("  {:<40} {:<22} id {}".format(path, kind, public_key_id(kind, block)))
