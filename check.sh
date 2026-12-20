#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
for f in *.sh; do bash -n "$f"; done
for f in examples/*.json; do python3 -I -m json.tool "$f" >/dev/null; done
python3 -B -m unittest discover -v
if command -v systemd-analyze >/dev/null; then
    systemd-analyze verify systemd/*.service systemd/*.timer
fi
