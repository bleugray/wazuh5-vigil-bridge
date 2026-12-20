#!/usr/bin/env bash
set -euo pipefail
sudo test -f /usr/local/lib/vigil-bridge/.community-install
for job in vigil-kev vigil-bridge@preview vigil-bridge@patches vigil-inventory vigil-review; do
    if ! sudo systemctl start "$job.service"; then
        sudo journalctl -u "$job.service" -n 15 --no-pager
        exit 1
    fi
    sudo journalctl -u "$job.service" -n 6 --no-pager
done
echo 'Preview complete. Inspect local reports before enabling delivery.'
