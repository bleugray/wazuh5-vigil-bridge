#!/usr/bin/env bash
set -euo pipefail
[[ ${1:-} == --send-findings ]] || { echo 'Read README.md. To enable writes use bash enable.sh --send-findings'; exit 2; }
cd "$(dirname "$0")"
bash preview.sh
sudo touch /etc/vigil-bridge-split
sudo systemctl enable --now vigil-{kev,inventory,review,bridge}.timer
sudo systemctl list-timers 'vigil-*' --no-pager
