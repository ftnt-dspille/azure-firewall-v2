# Azure Firewall v2 connector for FortiSOAR

Version 3.0.0. Manages Azure Firewalls, firewall policies, rule collection groups and IP groups through
Azure Resource Manager (ARM). Block and unblock work on firewall IP groups that a policy rule references,
so one playbook step blocks an address at the firewall and the next one rolls it back.

Major version 3 changes from the stock 2.x connector:

- Application permissions only. The on-behalf-of user mode (authorization code, refresh token) is gone.
- Typed input and output models for every operation (`typed/models.py`). Inputs are validated before any
  ARM call; an invalid IP or CIDR is refused without a network round trip.
- `block_ip` and `unblock_ip` return a structured result (`changed`, `added`, `already_present`,
  `removed`, `not_present`, `ip_addresses`, `ip_group`) instead of the raw IP group, or a bare string
  when nothing changed.
- `unblock_ip` no longer sends a doubled slash to ARM. Tag updates no longer fail when a firewall has no
  tags yet.
- A generic `execute_api_request` operation calls any ARM path with the connector's own credentials.
- Throttling (429) and transient server errors (5xx) are retried.
- Tokens are cached in process per configuration and refreshed one minute before expiry.

## Operations

| Operation | Purpose |
|---|---|
| Get Firewall | Read one firewall |
| Delete Firewall | Delete one firewall (stops billing) |
| Update Firewall Tags | Merge tags into a firewall |
| List Learned Prefixes | Prefixes learned for forced tunnelling |
| Get Firewalls List | Firewalls in the resource group or subscription |
| Get Firewall Policy | Read one policy |
| Delete Firewall Policy | Delete one policy |
| Update Firewall Policy Tags | Merge tags into a policy |
| Get Firewall Policies List | Policies in the resource group or subscription |
| Get Firewall Policy Rule Collection | Read one rule collection group |
| Delete Firewall Policy Rule Collection | Delete one rule collection group |
| Get Firewall Policy Rule Collection Groups List | Rule collection groups of a policy |
| Get Firewall IP Group | Read one IP group |
| Delete Firewall IP Group | Delete one IP group |
| Get IP Groups List | IP groups in the resource group or subscription |
| Get Service Tag | Azure service tags for a region |
| Block IP | Add addresses or CIDR ranges to an IP group |
| Unblock IP | Remove addresses or CIDR ranges from an IP group |
| Execute API Request | Any ARM path, with the connector's credentials |

## Setting up a test environment

Placeholders in angle brackets. Never commit real IDs, names or addresses.

```bash
az login
az account set --subscription <subscription-id>

# 1. Resource group and a virtual network with a firewall subnet and a management subnet
az group create -n <resource-group> -l eastus
az network vnet create -g <resource-group> -n <vnet-name> --address-prefixes <vnet-address-space> \
  --subnet-name <workload-subnet> --subnet-prefixes <workload-subnet-prefix>
az network vnet subnet create -g <resource-group> --vnet-name <vnet-name> \
  -n AzureFirewallSubnet --address-prefixes <firewall-subnet-prefix>
az network vnet subnet create -g <resource-group> --vnet-name <vnet-name> \
  -n AzureFirewallManagementSubnet --address-prefixes <firewall-mgmt-subnet-prefix>

# 2. App registration for the connector (application permissions, single tenant)
az ad app create --display-name <app-display-name>
az ad sp create --id <client-id>
az ad app credential reset --id <client-id>          # copy the password into the connector config
az role assignment create --assignee <client-id> --role "Network Contributor" \
  --scope /subscriptions/<subscription-id>/resourceGroups/<resource-group>
```

The seed script creates the lab objects the tests use. Free objects first, then the billable firewall:

```bash
export AZ_RESOURCE_GROUP=<resource-group>
export AZ_FIREWALL_MGMT_PREFIX=<firewall-mgmt-subnet-prefix>   # /26 inside the VNet, not used by other subnets
python tools/seed_firewall.py prepare    # IP group, Basic policy, rule collection group that denies the IP group
python tools/seed_firewall.py firewall   # public IPs (Standard, two of them) and a Basic firewall (about 10 minutes)
python tools/seed_firewall.py teardown   # deletes firewall, public IPs, policy and IP group, firewall first
```

A Basic firewall needs the management subnet and a management public IP. The firewall, both public IPs and
the policy run charges while they exist. `teardown` is the safety net; the live tests delete their own
objects with the connector's delete operations.

Connector configuration (FortiSOAR > Connectors > Azure Firewall v2):

| Field | Value |
|---|---|
| Server URL | `https://management.azure.com` |
| Tenant ID | `<tenant-id>` |
| Client ID | `<client-id>` |
| Client Secret | the password from `az ad app credential reset` |
| Subscription ID | `<subscription-id>` |
| Resource Group Name | `<resource-group>` |
| API Version | `2024-05-01` |
| Entra ID Authority Host | empty (public Azure) |
| API Base URL (override) | empty; leave empty for the real service, set to a mock server for demos and tests |
| Authority Base URL (override) | empty; same rule |
| Verify SSL | on |

## Tests

```
pytest tests/test_offline.py        # every operation against its live mock, error branches, no network
pytest tests                        # adds the coverage gate (models, mocks, error mocks, offline calls)
```

Capture the mocks from the subscription (credentials from the environment, never printed):

```bash
envrun <env-file> -- python tools/capture_firewall.py capture
envrun <env-file> -- python tools/capture_firewall.py record <box-results.json>   # delete operations
```

Mocks live in `fixtures/live/` (success payloads, `errors/` and `status/`). `fixtures/synthetic/` holds the one
status class that cannot be provoked on demand (429). `fixtures/registry.py` says why.

## Playbooks

`playbooks/playbooks.yaml` (compiled to `playbooks/playbooks.json`):

1. Block Attacker IP at Azure Firewall: block, then verify the IP group. Outcomes `blocked`,
   `already_blocked`, `block_failed`, `verify_failed`.
2. Roll Back Attacker IP Block: unblock, then verify. Outcomes `unblocked`, `already_clear`,
   `unblock_failed`, `verify_failed`.
3. Inspect Azure Firewall: read the firewall. Outcomes `healthy`, `not_ready`, `not_found`.

## Live test results

Live-verified on 8.0.1 against a Basic-tier firewall in a lab resource group (3.0.1; the first window ran 3.0.0, which
lacked the retry for update-or-delete conflicts).

Operations (all 19 run through the connector on the lab box):

| Operation | Live result |
|---|---|
| Get Firewall | success; error (404) |
| Delete Firewall | success (202); error (403 in a resource group the test identity cannot write to) |
| Update Firewall Tags | success |
| List Learned Prefixes | success (empty for a firewall without forced tunnelling); error (404) |
| Get Firewalls List | success (resource group); error (403 on a resource group without a role) |
| Get Firewall Policy | success; error (404) |
| Delete Firewall Policy | success (200); error (403 outside the lab group) |
| Update Firewall Policy Tags | success; error (404) |
| Get Firewall Policy Rule Collection Groups List | success; error (404) |
| Get Firewall Policy Rule Collection | success; error (404) |
| Delete Firewall Policy Rule Collection | success (202); error (400 invalid name) |
| Get Firewall Policies List | success (resource group); error (403 on a resource group without a role) |
| Get Firewall IP Group | success; error (404) |
| Delete Firewall IP Group | success (200); error (403 outside the lab group) |
| Get IP Groups List | success (resource group); error (403 on a resource group without a role) |
| Get Service Tag | success (eastus); error (400 unknown region) |
| Block IP | success (new address, changed); already-present case (no write); error (404) |
| Unblock IP | success (removed); not-present case (no write); error (404) |
| Execute API Request | success (GET); error (400 invalid request body) |

Authentication: a wrong client secret is refused by Entra ID with 401 (live). Throttling (429) is synthetic.

Playbook branches (each run live on the lab box):

| Playbook | Branch | Live result |
|---|---|---|
| Block Attacker IP at Azure Firewall | newly blocked (`blocked`) | taken |
| | already in the group (`already_blocked`) | taken |
| | connector refused: invalid address (`block_failed`) | taken |
| | connector refused: unknown IP group (`block_failed`) | taken |
| | read-back does not show the address (`verify_failed`) | not live-tested: the read-back cannot be made to disagree with the write on demand |
| Roll Back Attacker IP Block | removed (`unblocked`) | taken |
| | not in the group (`already_clear`) | taken |
| | connector refused: unknown IP group (`unblock_failed`) | taken |
| | read-back still shows the address (`verify_failed`) | not live-tested: same reason as above |
| Inspect Azure Firewall | provisioned and ready (`healthy`) | taken |
| | read but not ready (`not_ready`) | taken while the firewall was deleting |
| | cannot read the firewall (`not_found`) | taken after deletion |

The firewall was created for the read and inspect runs and deleted by the connector's delete operation; Azure
returned not-found for the firewall and both public IPs afterwards. The IP group, policy and rule collection
group were created free of charge and deleted by the connector's delete operations.

## Packaging

Release artifacts are built from the connector sources; README, release notes, tests and tools are not shipped in the package.

### Make targets

- `make test`: offline suite with the coverage gate (`COV_MIN`, default 80). No Azure call.
- `make seed`: creates the billable firewall lab (about 10 minutes) and writes its names to `scratch/seed.json`.
  Not run by the standing harness; the names in `scratch/seed.json` are what `live.yaml` reads.
- `make teardown`: deletes the firewall, its public IPs, policy and IP group, and clears the names from
  `scratch/seed.json`. Run after each live window; the firewall bills by the hour.
- `make warm INSTANCE=<alias>`: writes `.cache/fsr_reference.db`, the box's catalog copy for the playbook compile.
- `make live INSTANCE=<alias>`: installs the staged connector if the box does not serve it, compiles and deploys
  the playbooks, runs every operation and branch in `live.yaml`, and writes `docs/live-record.json`. Firewall
  items report needs-provisioning while the lab firewall is torn down. Add `LIVE_ENV=<envrun file>` for
  credentials and `PYFSR="-e /path/to/pyfsr"` for a local pyfsr build.
