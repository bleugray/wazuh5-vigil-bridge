# Operating the bridge

## What reaches Vigil

The bridge polls high and critical Wazuh 5 findings. A successful first sync covers seven days. Later runs overlap the previous checkpoint by 15 minutes. Events arriving later than the overlap can be missed. Records are batched in tens. A failed acknowledgement can cause retries. Stable IDs help deduplication, which also depends on Vigil. Regular delivery counters exclude separate urgent notices.

With /etc/vigil-bridge-split present, vulnerability-detected findings with a host and CVE enter local history. Other eligible events continue to Vigil. With a healthy catalog, a historical match raises a critical review once per host, CVE and reason in a rolling 30-day window. New KEV entries may therefore trigger review of an already patched machine. A stale cache (24 hours), invalid watchlist or unreadable feed restores ordinary ingestion. Deleting the split flag resumes ordinary routing without backfilling old detections.

The inventory report instead checks all returned CVEs against KEV. The two searches do not form an atomic snapshot. Each pattern is limited to 10,000 documents. Missing agents, stale data, filters and reused IDs affect coverage. Compare IDs with enrollment records. Group counts can overlap. This report sends no notifications and excludes the watchlist.

## Interpreting remediation

Review uses historical hostnames and a unique current system record to select an agent ID. Verify aliases and re-enrollment manually. A query returning more than 2,000 vulnerability documents per host fails the review for that host.

- LISTED means a package still matches in inventory.
- ABSENT_REVIEW requires a nonempty vulnerability result and a system modification newer than the detection and no more than 24 hours old. It is not a scan heartbeat.
- UNKNOWN signals insufficient evidence, including an empty inventory. A failed read leaves earlier observations in the database.

Review links are reconstructed from local notification data. Verify them in Vigil. Confirm agent check-in, refreshed inventory, package version and affected service before recording resolution. The connector never changes a case. See the [Vigil 1.4.1 finding router](https://github.com/Vigil-SOC/vigil/blob/v1.4.1/core/api/v1/findings_router.py) for derived case state.

## Troubleshooting

| Symptom | Check |
|---|---|
| HTTP 403 | Check the reader role, mapping and exact pattern in the failing request. |
| HTTP 401 | Check expiration, username and token placement. Rotate via credentials.sh. |
| TLS verification failure | Confirm the indexer CA chain and IP subject alternative name. |
| Connection refused | Check local listener, tunnel, API port and service start order. |
| Incomplete search | Check shard health, counts, search permissions and limits. More than 500 findings within one second halts sync to avoid skipping data. |
| Cache failure | Check vigil-kev.service logs, outbound HTTPS, system clock and feed date. Downloads over 14 days old are rejected. |
| Missing inventory | Check the timer, service result, report time and Wazuh inventory collection. A failed run can leave an older report. |

## Stop, upgrade and roll back

Run these commands in Bash. Disable timers and wait for running jobs to finish before upgrades, credential rotation or backup.

```bash
sudo systemctl disable --now vigil-{bridge,review,inventory,kev}.timer
sudo systemctl list-units 'vigil-*' --state=running,activating
```

Back up /etc/vigil-connector, the watchlist, split flag and /var/lib/vigil-* privately while stopped. Keep database backups consistent. From the new release run `bash install.sh upgrade`. This saves old code and units under /var/backups/wazuh5-vigil-bridge. To restore the latest code backup while timers remain stopped, run `bash install.sh rollback`. Neither operation rewinds credentials, local databases or imported findings. Preview again with `bash preview.sh`, then opt in with `bash enable.sh --send-findings`. The installer is for community builds only.

The patch and seen tables age out after 30 days of successful processing. Review links and transitions are retained locally until removed. Plan retention, rotate credentials, and revoke both accounts when retiring the service.
