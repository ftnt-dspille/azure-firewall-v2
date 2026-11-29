"""Create or tear down the Azure Firewall lab objects the live tests use.

Placeholder data only: the seeded IP group holds 203.0.113.200 (TEST-NET-3), the deny rule matches that
group, and nothing here references a real host.

  python tools/seed_firewall.py prepare   # free objects: IP group, policy, rule collection group
  python tools/seed_firewall.py firewall  # the billable parts: public IP and Basic firewall (about 10 min)
  python tools/seed_firewall.py teardown  # safety net: deletes whatever still exists, firewall first

Environment: AZ_RESOURCE_GROUP (default rg-example), AZ_LOCATION (default eastus), and optional name overrides
AZ_VNET, AZ_FIREWALL_NAME, AZ_FIREWALL_POLICY_NAME, AZ_IP_GROUP_NAME, AZ_RULE_GROUP_NAME, AZ_PUBLIC_IP_NAME. The
signed-in az CLI identity needs Network Contributor (or Owner) on the resource group. The VNet must already have
the AzureFirewallSubnet; the management subnet (AZ_FIREWALL_MGMT_PREFIX, a /26) is created here.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

RG = os.environ.get('AZ_RESOURCE_GROUP', 'rg-example')
LOCATION = os.environ.get('AZ_LOCATION', 'eastus')
VNET = os.environ.get('AZ_VNET', 'vnet-example')
PUBLIC_IP = os.environ.get('AZ_PUBLIC_IP_NAME', 'pip-example')
MGMT_PUBLIC_IP = PUBLIC_IP + '-mgmt'  # Basic SKU needs a management IP configuration
MGMT_SUBNET = 'AzureFirewallManagementSubnet'
MGMT_PREFIX = os.environ.get('AZ_FIREWALL_MGMT_PREFIX', '')
FIREWALL = os.environ.get('AZ_FIREWALL_NAME', 'afw-example')
POLICY = os.environ.get('AZ_FIREWALL_POLICY_NAME', 'fwp-example')
IP_GROUP = os.environ.get('AZ_IP_GROUP_NAME', 'ipg-example')
RULE_GROUP = os.environ.get('AZ_RULE_GROUP_NAME', 'rcg-example')
SEED_IP = '203.0.113.200'


def az(*args: str, check: bool = True) -> str:
    result = subprocess.run(['az', *args, '-o', 'json'], capture_output=True, text=True)
    if check and result.returncode != 0:
        sys.exit('az %s failed: %s' % (' '.join(args[:3]), result.stderr.strip()[:400]))
    return result.stdout.strip()


def exists(*args: str) -> bool:
    return subprocess.run(['az', *args, '-o', 'none'], capture_output=True).returncode == 0


def subscription_path(kind: str, name: str) -> str:
    sub = json.loads(az('account', 'show'))['id']
    return '/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Network/%s/%s' % (sub, RG, kind, name)


def prepare() -> None:
    if not exists('network', 'ip-group', 'show', '-g', RG, '-n', IP_GROUP):
        az('network', 'ip-group', 'create', '-g', RG, '-n', IP_GROUP, '-l', LOCATION,
           '--ip-addresses', SEED_IP)
    if not exists('network', 'firewall', 'policy', 'show', '-g', RG, '-n', POLICY):
        az('network', 'firewall', 'policy', 'create', '-g', RG, '-n', POLICY, '-l', LOCATION, '--sku', 'Basic')
    ip_group_id = json.loads(az('network', 'ip-group', 'show', '-g', RG, '-n', IP_GROUP))['id']
    body = {'properties': {'priority': 100, 'ruleCollections': [{
        'ruleCollectionType': 'FirewallPolicyFilterRuleCollection',
        'name': 'rc-blocklist', 'priority': 100, 'action': {'type': 'Deny'},
        'rules': [{'ruleType': 'NetworkRule', 'name': 'deny-blocklist', 'ipProtocols': ['Any'],
                   'sourceIpGroups': [ip_group_id], 'destinationAddresses': ['*'],
                   'destinationPorts': ['*']}]}]}}
    path = subscription_path('firewallPolicies', POLICY) + '/ruleCollectionGroups/' + RULE_GROUP
    az('rest', '--method', 'put', '--url', 'https://management.azure.com%s?api-version=2024-05-01' % path,
       '--body', json.dumps(body))
    print('prepared: ip group, policy, rule collection group')


def firewall() -> None:
    if not MGMT_PREFIX:
        sys.exit('set AZ_FIREWALL_MGMT_PREFIX to a /26 inside the VNet (the management subnet)')
    if not exists('network', 'public-ip', 'show', '-g', RG, '-n', PUBLIC_IP):
        az('network', 'public-ip', 'create', '-g', RG, '-n', PUBLIC_IP, '-l', LOCATION,
           '--sku', 'Standard', '--allocation-method', 'Static')
    if not exists('network', 'public-ip', 'show', '-g', RG, '-n', MGMT_PUBLIC_IP):
        az('network', 'public-ip', 'create', '-g', RG, '-n', MGMT_PUBLIC_IP, '-l', LOCATION,
           '--sku', 'Standard', '--allocation-method', 'Static')
    if not exists('network', 'vnet', 'subnet', 'show', '-g', RG, '--vnet-name', VNET, '-n', MGMT_SUBNET):
        az('network', 'vnet', 'subnet', 'create', '-g', RG, '--vnet-name', VNET, '-n', MGMT_SUBNET,
           '--address-prefixes', MGMT_PREFIX)
    if not exists('network', 'firewall', 'show', '-g', RG, '-n', FIREWALL):
        # Blocks until provisioned (about 10 minutes); the policy and both public IPs must exist first.
        az('network', 'firewall', 'create', '-g', RG, '-n', FIREWALL, '-l', LOCATION,
           '--vnet-name', VNET, '--public-ip', PUBLIC_IP, '--firewall-policy', POLICY,
           '--sku', 'AZFW_VNet', '--tier', 'Basic',
           '--conf-name', 'fw-ipconfig', '--m-conf-name', 'mgmt-ipconfig', '--m-public-ip', MGMT_PUBLIC_IP)
    print('firewall provisioning state:',
          az('network', 'firewall', 'show', '-g', RG, '-n', FIREWALL, '--query', 'provisioningState'))


def teardown() -> None:
    if exists('network', 'firewall', 'show', '-g', RG, '-n', FIREWALL):
        az('network', 'firewall', 'delete', '-g', RG, '-n', FIREWALL)
    for pip in (PUBLIC_IP, MGMT_PUBLIC_IP):
        if exists('network', 'public-ip', 'show', '-g', RG, '-n', pip):
            az('network', 'public-ip', 'delete', '-g', RG, '-n', pip)
    if exists('network', 'firewall', 'policy', 'show', '-g', RG, '-n', POLICY):
        az('network', 'firewall', 'policy', 'delete', '-g', RG, '-n', POLICY)
    if exists('network', 'ip-group', 'show', '-g', RG, '-n', IP_GROUP):
        az('network', 'ip-group', 'delete', '-g', RG, '-n', IP_GROUP)
    checks = {
        'firewall': ('network', 'firewall', 'show', '-g', RG, '-n', FIREWALL),
        'public IP': ('network', 'public-ip', 'show', '-g', RG, '-n', PUBLIC_IP),
        'management public IP': ('network', 'public-ip', 'show', '-g', RG, '-n', MGMT_PUBLIC_IP),
        'policy': ('network', 'firewall', 'policy', 'show', '-g', RG, '-n', POLICY),
        'IP group': ('network', 'ip-group', 'show', '-g', RG, '-n', IP_GROUP),
    }
    for label, args in checks.items():
        print(label, 'still present' if exists(*args) else 'absent (not found)')


if __name__ == '__main__':
    commands = {'prepare': prepare, 'firewall': firewall, 'teardown': teardown}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit(__doc__)
    commands[sys.argv[1]]()
