#!/usr/bin/env python3
"""Fixtures for ci/conformance.py (docs/CLI-STANDARD.md E8): prints one JSON line with the cases, then waits for stdin to close.
Local files only: this tool does not touch the network (an unreachable target cannot happen, so no `unreachable` case)."""
import json
import os
import sys

CLEAN = """server_tokens off;
server {
    listen 443 ssl http2;
    server_name example.test;
    ssl_certificate /x.pem;
    ssl_certificate_key /x.key;
    ssl_dhparam /dh.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Content-Security-Policy "default-src 'self'" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    location / { root /srv; }
}
"""
work = sys.argv[1]
os.makedirs(work, exist_ok=True)
clean = os.path.join(work, "clean.conf")
weak = os.path.join(work, "weak.conf")
with open(clean, "w") as f:
    f.write(CLEAN)
with open(weak, "w") as f:
    f.write(CLEAN.replace("TLSv1.2 TLSv1.3", "SSLv3 TLSv1"))
cases = {
    "clean": {"args": [clean]},
    "findings": {"args": [weak]},
    "bad_input": {"args": [os.path.join(work, "does-not-exist.conf")]},
}
print(json.dumps({"cases": cases}), flush=True)
sys.stdin.read()
