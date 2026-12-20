# Security and trust boundaries

- Use a dedicated trusted host. Loopback HTTP does not authenticate the listener. An unrelated local process binding the expected port could receive the bearer token.
- The connector reads selected fields including event text for local PowerShell 4104 checks. Script text and original event XML are excluded from the outbound schema. A hash, process ID, execution SID and a fixed description for a recognized policy check can be included. Rule titles, names, IP addresses and IDs may themselves be sensitive.
- Treat event fields as untrusted evidence. Imported findings may initiate downstream workflows under Vigil settings. Keep automation disabled during evaluation.
- The role permits search across the specified patterns. Restrict the reader, token and host accordingly. systemd loads credentials at start. The connector units restrict networking to loopback on systems supporting systemd IP filtering. The separate KEV service has no indexer or Vigil credentials.
- Protect state directories, journals, backups and exports. Reports include hostnames, package versions and finding IDs. Monitor service failures and check timestamps. Removing local files does not remove imported findings.

## Reporting a vulnerability

Use GitHub private vulnerability reporting if enabled. Otherwise ask for a private channel without disclosing technical details. Never attach tokens, credentials, customer events, host lists or full logs.
