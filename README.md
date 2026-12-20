# Wazuh 5 → Vigil SOC

Send high and critical Wazuh 5 findings to Vigil, group routine vulnerability detections by package and elevate matches from the CISA Known Exploited Vulnerabilities (KEV) catalog or a local watchlist.

**Community preview 0.1.0** · Python 3.11+ standard library · Linux with systemd

We tested the bridge on a **fresh Wazuh 5.0.0 all-in-one installation on an existing Ubuntu 26.04.1 LTS VM** with seven freshly enrolled Windows agents running Wazuh 5.0.0. The bridge queried the local indexer over HTTPS and reached Vigil 1.4.1 through an SSH tunnel. [Deployment history](docs/setup.md#deployment-used-during-development) explains why we rebuilt Wazuh. The bridge itself requires no rebuild or additional VM.

We deployed the components in stages. The consolidated community installer has passed local checks and still needs an end-to-end installation test.

## How it works

```mermaid
flowchart TD
    A["Wazuh 5 high and critical findings"] --> B{"Mapped vulnerability?"}
    B -->|No| C["Vigil findings"]
    B -->|Yes| D["Local patch history"]
    D --> E{"KEV or watchlist?"}
    E -->|Yes| C
    E -->|No| F["Weekly patch summary"]
    G["Wazuh inventory"] --> H["Package and KEV report"]
    G --> I["Remediation review"]
    D --> I
```

The separate inventory report checks **all severities** across agents visible in the system and vulnerability indices. It can uncover a KEV that predates the event window. Inventory-only matches stay local. The bridge never patches endpoints, dismisses findings or closes cases.

**Fallback:** A missing or stale KEV cache or invalid watchlist sends individual eligible vulnerability events through normal ingestion. That can increase volume. Review [data handling](SECURITY.md) first.

## Quick start

Run these steps on the Wazuh host with systemd, Python 3.11 or newer, sudo, CA certificates and access to the local indexer. Keep AutoOps disabled during evaluation. Native Vigil triage can still run on imported findings.

**Already running the bridge?** Skip the first-install steps. The installer stops if it finds existing bridge files, accounts or services. For a previous community installation, follow the [upgrade instructions](docs/operations.md#stop-upgrade-and-roll-back). Earlier staged deployments have no automated migration path. Leave those services and their state in place.

1. [Configure read-only index access and local endpoints](docs/setup.md). Defaults are HTTPS on 127.0.0.1 port 9200 and HTTP on loopback port 6987 for Vigil. For the SSH tunnel example, set `VIGIL_PORT=16987` in the settings file before preview.
2. Clone and inspect the repository. Run the installer as a regular sudo-capable user. It installs files but starts no timers.

```bash
git clone https://github.com/bleugray/wazuh5-vigil-bridge.git
cd wazuh5-vigil-bridge
bash check.sh
bash install.sh
sudoedit /etc/vigil-connector/settings
bash credentials.sh /path/to/indexer-ca.pem
bash preview.sh
```

3. Inspect the reports. Preview reads Wazuh, authenticates to Vigil, fetches the public CISA catalog and writes local state. It imports no findings.

```bash
sudo less /var/lib/vigil-bridge/patch-summary.txt
sudo less /var/lib/vigil-inventory/inventory.txt
sudo less /var/lib/vigil-review/inventory.txt
```

4. **Opt in to live ingestion** only after checking scope and volume. The first sync can send up to seven days of eligible history. Preview counts before split routing can exceed live imports.

```bash
bash enable.sh --send-findings
sudo systemctl list-timers 'vigil-*' --no-pager
sudo journalctl -u vigil-bridge@sync.service -n 12 --no-pager
```

| Timer | Schedule | Result |
|---|---|---|
| vigil-bridge | Every minute | Vigil ingestion and patch summary |
| vigil-kev | Hourly | Local copy of public CISA CVE IDs |
| vigil-inventory | 15 minutes after completion | Package groups and KEV matches |
| vigil-review | 15 minutes after completion | Observed changes and linked finding IDs |

## Reading the reports

Two synthetic examples show the distinction between inventory and history.

```text
042 demo-workstation | ExampleApp [2.1.0] | High | CVEs=3 KEV=1
  KEV CVE-2026-10001 ABSENT_REVIEW wz5-patch-...
```

The first line groups current inventory by agent, package and version. The second is a historical notice that needs human review. Check agent identity, connectivity, scan freshness and installed version before closing any investigation.

[Setup and field mapping](docs/setup.md) · [Operations and rollback](docs/operations.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [License](LICENSE)
