#!/usr/bin/env bash
# Manage community installations only. No service starts, credential prompts or network calls.
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:-install}
case "$mode" in install|upgrade|rollback) ;; *) echo "Usage: bash install.sh [install|upgrade|rollback]"; exit 2;; esac
[[ $EUID != 0 ]] || { echo "Run as a regular user with sudo access."; exit 1; }
app=/usr/local/lib/vigil-bridge
units=/etc/systemd/system
conf=/etc/vigil-connector
base=/var/backups/wazuh5-vigil-bridge
files=(bridge.py kev.py inventory33.py reconcile.py VERSION)
unitfiles=(vigil-bridge.timer vigil-bridge@.service vigil-inventory.{timer,service} vigil-review.{timer,service} vigil-kev.{timer,service})
fail() { echo "$*" >&2; exit 1; }
if [[ $mode != rollback ]]; then
    /usr/bin/python3 -I -c 'import sys; assert sys.version_info >= (3,11)'
    bash check.sh
fi
sudo -v
if [[ $mode == install ]]; then
    for p in "$app" "$conf" /etc/vigil-bridge-split /etc/vigil-bridge-watch.txt /var/lib/vigil-{bridge,kev,review,inventory} "$base"; do
        if sudo test -e "$p" || sudo test -L "$p"; then fail "Existing bridge path $p. Stopped to preserve it. See README.md for existing installations."; fi
    done
    for unit in "${unitfiles[@]}"; do
        if sudo test -e "$units/$unit" || sudo test -L "$units/$unit" || systemctl cat "$unit" >/dev/null 2>&1; then
            fail "Refusing to replace $unit"
        fi
    done
    for name in vigil-connector vigil-kev; do
        if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then fail "Existing account or group $name"; fi
    done
    for name in vigil-connector vigil-kev; do
        sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$name"
    done
    sudo install -d -m 0755 "$app"
    sudo install -d -m 0700 "$conf" "$base"
    sudo install -m 0600 examples/settings "$conf/settings"
    sudo install -m 0640 -g vigil-connector /dev/null /etc/vigil-bridge-watch.txt
else
    sudo test -f "$app/.community-install" || fail "Only community installations can be updated."
    for unit in vigil-{bridge,kev,review,inventory}.timer vigil-{kev,review,inventory}.service vigil-bridge@{pilot,patches,sync,preview,review}.service; do
        status=$(systemctl show --value -p ActiveState "$unit")
        [[ $status == inactive || $status == failed ]] || fail "Stop timers and wait for $unit to finish."
    done
fi
copy_set() {
    local src=$1 dest=$2 u f
    for f in "${files[@]}"; do
        sudo install -m 0644 "$src/$f" "$dest/$f"
    done
    for u in "${unitfiles[@]}"; do
        sudo install -m 0644 "$src/systemd/$u" "$units/$u"
    done
}
if [[ $mode == rollback ]]; then
    sudo test -f "$base/previous/complete" || fail "No complete backup."
    copy_set "$base/previous" "$app"
else
    if [[ $mode == upgrade ]]; then
        backup=$(sudo mktemp -d "$base/release.XXXXXXXX")
        sudo mkdir "$backup/systemd"
        for f in "${files[@]}"; do sudo cp "$app/$f" "$backup/"; done
        for u in "${unitfiles[@]}"; do sudo cp "$units/$u" "$backup/systemd/"; done
        sudo touch "$backup/complete"
        sudo ln -sfnT "$backup" "$base/previous"
        echo "Previous code and units: $backup"
    fi
    copy_set . "$app"
fi
sudo systemctl daemon-reload
sudo touch "$app/.community-install"
echo "Files installed. No timers started. Follow README.md to preview."
