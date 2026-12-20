# Connection and permissions

## Deployment used during development

We upgraded the existing Ubuntu VM to 26.04.1 LTS. Our first attempt to migrate Wazuh 4.x to 5 in place ran into Windows agent issues. We kept the VM and its operating system, removed the Wazuh manager, indexer and dashboard, and installed all three components fresh at version 5.0.0-1. We verified that the new manager had zero enrolled agents, then reinstalled the Windows agents and confirmed all seven were active on 5.0.0.

That fresh Wazuh deployment was the baseline for bridge testing. We did not validate the bridge on an in-place Wazuh upgrade. **Keep your existing Wazuh data and agents when installing the bridge.** The rebuild was a separate troubleshooting decision.

The bridge services ran on the same VM. They queried the local indexer at `https://127.0.0.1:9200`. An SSH tunnel on that VM forwarded `127.0.0.1:16987` to the Vigil API on the remote host. The community installer defaults to port 6987 for a local Vigil instance. To reproduce the tunneled setup, configure the forward below and change the port in settings. See the [Wazuh indexer examples](https://documentation.wazuh.com/current/user-manual/indexer-api/use-case.html) and [Vigil integration documentation](https://vigilsoc.org/docs/integrations/wazuh/).

## Wazuh

Create a dedicated internal indexer user named `vigil-reader` with a unique password. Create a new role using [the role body](../examples/indexer-role.json), then map the user with [the mapping body](../examples/role-mapping.json). Use these endpoints in an authorized administrative session. Verify both names are unused first. PUT replaces an existing definition.

```text
GET /_plugins/_security/api/roles/vigil_bridge_search
GET /_plugins/_security/api/rolesmapping/vigil_bridge_search
PUT /_plugins/_security/api/roles/vigil_bridge_search
PUT /_plugins/_security/api/rolesmapping/vigil_bridge_search
```

Copy the corresponding JSON body after each PUT. Check the user can search all three patterns. Never put administrator credentials in the bridge. A restricted document view can silently omit hosts.

| Pattern | Selected fields and use |
|---|---|
| `wazuh-findings-v5-*` | Index and document ID form the deduplication key. Rule level, title, ID, MITRE IDs, agent name, timestamp and event context supply the finding. |
| `wazuh-states-inventory-system-*` | Agent ID and name, OS build and modification time provide host context. |
| `wazuh-states-vulnerabilities-*` | Agent ID, CVE, severity, package and version provide inventory matches. |

Use a public PEM CA certificate that validates the indexer certificate for **127.0.0.1**. If its subject alternative names do not include this IP, provision a matching certificate. Keep TLS verification enabled.

## Vigil

Use a token authorized for GET `/api/ingest/jobs` and POST `/api/ingest/ingest-string`. Verify the contract against your deployed version. The latter accepts form fields `format=jsonl`, `data_type=finding` and `data`. The bridge checks import, skip and error counts before recording delivery. The token must stay valid for scheduled runs.

The HTTP listener must be a trusted local Vigil process. For remote Vigil use a supervised SSH forward with a verified host key. Here is a foreground example for testing. Replace the destination and confirm the remote API port.

```bash
ssh -N -o ExitOnForwardFailure=yes -o StrictHostKeyChecking=yes \
  -L 127.0.0.1:16987:127.0.0.1:6987 bridge@vigil.example.org
```

Set `VIGIL_PORT=16987` in /etc/vigil-connector/settings for that example. The installer does not manage SSH keys, tunnel startup or host trust. Stop ingestion if the tunnel is unavailable.

## Configuration

Use [settings](../examples/settings) for the reader name and ports. Keep the settings file root-owned. Run credentials.sh on an interactive terminal. It writes the reader password, bearer token and CA under /etc/vigil-connector with mode 0600. The command overwrites all three. Never place them in this repository.

The optional /etc/vigil-bridge-watch.txt accepts one CVE per line with optional # comments. Preserve group read access for vigil-connector. Only the isolated vigil-kev service requires outbound HTTPS to raw.githubusercontent.com for [CISA's catalog](https://github.com/cisagov/kev-data).
