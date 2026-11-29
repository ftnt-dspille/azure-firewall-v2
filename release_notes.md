# Release notes

## 3.0.1

- Retries ARM write conflicts that report an update or delete still in progress (for example, deleting a
  firewall policy while its rule collection group is updating), in addition to "Previous request in-progress".
- Found during the live test on the lab box: the IP group read-modify-write can wait behind a firewall
  policy update, so block and unblock calls may take longer than a client's default read timeout.

## 3.0.0

Major rewrite of the Azure Firewall connector as azure-firewall-v2.

- Application permissions only (client credentials). The on-behalf-of user mode is removed.
- Typed pydantic input and output models for every operation; inputs are validated before any ARM call.
- Block IP and Unblock IP return a structured result (changed, added, already_present, removed, not_present,
  ip_addresses, ip_group) instead of the raw IP group or a bare string.
- Unblock IP no longer sends a doubled slash in the URL; tag updates work when a resource has no tags yet.
- New generic operation Execute API Request: any ARM path under /subscriptions/ or /providers/, with the
  connector's own credentials and a guard against leaving the ARM host.
- ARM throttling (429) and transient server errors (5xx) are retried; tokens are cached per configuration.
- Use-case playbooks: block an attacker IP at the firewall and verify it, roll the block back, and inspect a
  firewall.
