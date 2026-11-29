"""Operation handlers for the Azure Firewall v2 connector.

Each handler takes the validated input as a dict and returns a plain dict or list; the connector
validates the result against the operation's output model before returning it.
"""
from __future__ import annotations

import ipaddress

from connectors.core.connector import ConnectorError

from .connections import FirewallClient, parse_body


def _client(config: dict) -> FirewallClient:
    return FirewallClient(config)


def _location_of(group: dict) -> str:
    location = group.get('location')
    if not location:
        raise ConnectorError('IP group response has no location; cannot update it')
    return location


def _canonical(address: str) -> str:
    """Compare IP entries the way Azure stores them: single hosts as addresses, ranges as networks."""
    try:
        if '/' in address:
            return str(ipaddress.ip_network(address, strict=False))
        return str(ipaddress.ip_address(address))
    except ValueError:
        return address


def _split_ips(value: str) -> list[str]:
    return [item.strip() for item in value.split(',') if item.strip()]


# --- Azure Firewall -------------------------------------------------------------------------

def get_firewall(config, params):
    client = _client(config)
    return client.get(client.rg_path('azureFirewalls', params['firewall_name']))


def delete_firewall(config, params):
    client = _client(config)
    name = params['firewall_name']
    status = client.delete(client.rg_path('azureFirewalls', name))
    return {'name': name, 'status_code': status, 'deleted': status in (200, 202)}


def update_firewall_tags(config, params):
    client = _client(config)
    path = client.rg_path('azureFirewalls', params['firewall_name'])
    current = client.get(path) or {}
    merged = dict(current.get('tags') or {})
    merged.update(params['tags'])
    patched = client.patch(path, {'tags': merged})
    return patched if patched else client.get(path)


def list_learned_prefixes(config, params):
    client = _client(config)
    return client.post(client.rg_path('azureFirewalls', params['firewall_name']) + '/learnedIPPrefixes') or {}


def get_firewalls_list(config, params):
    client = _client(config)
    if params.get('fetch_using') == 'Subscription':
        return client.get(client.sub_path('azureFirewalls'))
    return client.get(client.rg_path('azureFirewalls'))


# --- Firewall policies ----------------------------------------------------------------------

def get_firewall_policy(config, params):
    client = _client(config)
    return client.get(client.rg_path('firewallPolicies', params['firewall_policy_name']))


def delete_firewall_policy(config, params):
    client = _client(config)
    name = params['firewall_policy_name']
    status = client.delete(client.rg_path('firewallPolicies', name))
    return {'name': name, 'status_code': status, 'deleted': status in (200, 202)}


def update_firewall_policy_tags(config, params):
    client = _client(config)
    path = client.rg_path('firewallPolicies', params['firewall_policy_name'])
    current = client.get(path) or {}
    merged = dict(current.get('tags') or {})
    merged.update(params['tags'])
    patched = client.patch(path, {'tags': merged})
    return patched if patched else client.get(path)


def get_firewall_policies(config, params):
    client = _client(config)
    if params.get('fetch_using') == 'Subscription':
        return client.get(client.sub_path('firewallPolicies'))
    return client.get(client.rg_path('firewallPolicies'))


def get_firewall_policy_rule_collection(config, params):
    client = _client(config)
    path = client.rg_path('firewallPolicies', params['firewall_policy_name']) + \
        '/ruleCollectionGroups/' + params['rule_collection_group_name']
    return client.get(path)


def delete_firewall_policy_rule_collection(config, params):
    client = _client(config)
    path = client.rg_path('firewallPolicies', params['firewall_policy_name']) + \
        '/ruleCollectionGroups/' + params['rule_collection_group_name']
    status = client.delete(path)
    return {'name': params['rule_collection_group_name'], 'status_code': status, 'deleted': status in (200, 202)}


def get_firewall_policy_rule_collection_groups(config, params):
    client = _client(config)
    return client.get(client.rg_path('firewallPolicies', params['firewall_policy_name']) + '/ruleCollectionGroups')


# --- IP groups (block and unblock work on these) --------------------------------------------

def get_ip_group(config, params):
    client = _client(config)
    return client.get(client.rg_path('ipGroups', params['ip_group_name']))


def delete_ip_group(config, params):
    client = _client(config)
    name = params['ip_group_name']
    status = client.delete(client.rg_path('ipGroups', name))
    return {'name': name, 'status_code': status, 'deleted': status in (200, 202)}


def get_all_ip_group(config, params):
    client = _client(config)
    if params.get('fetch_using') == 'Subscription':
        return client.get(client.sub_path('ipGroups'))
    return client.get(client.rg_path('ipGroups'))


def block_ip(config, params):
    return _change_ip_group(config, params['ip_group_name'], _split_ips(params['ips']), block=True)


def unblock_ip(config, params):
    return _change_ip_group(config, params['ip_group_name'], _split_ips(params['ips']), block=False)


def _change_ip_group(config, name, requested, block):
    client = _client(config)
    path = client.rg_path('ipGroups', name)
    group = client.get(path) or {}
    existing = list((group.get('properties') or {}).get('ipAddresses') or [])
    keys = {_canonical(item) for item in existing}
    added, present, removed, absent = [], [], [], []
    if block:
        for ip in requested:
            if _canonical(ip) in keys:
                present.append(ip)
            else:
                added.append(ip)
                keys.add(_canonical(ip))
        if not added:
            return {'ip_group_name': name, 'changed': False, 'added': [], 'already_present': present,
                    'removed': [], 'not_present': [], 'ip_addresses': existing, 'ip_group': None}
        new_list = existing + added
    else:
        wanted = {_canonical(ip) for ip in requested}
        new_list = []
        for item in existing:
            if _canonical(item) in wanted:
                removed.append(item)
            else:
                new_list.append(item)
        absent = [ip for ip in requested if _canonical(ip) not in {_canonical(x) for x in removed}]
        if not removed:
            return {'ip_group_name': name, 'changed': False, 'added': [], 'already_present': [],
                    'removed': [], 'not_present': absent, 'ip_addresses': existing, 'ip_group': None}
    body = {'location': _location_of(group), 'tags': group.get('tags') or {},
            'properties': {'ipAddresses': new_list}}
    updated = client.put(path, body) or {}
    return {'ip_group_name': name, 'changed': True, 'added': added, 'already_present': present,
            'removed': removed, 'not_present': absent,
            'ip_addresses': list((updated.get('properties') or {}).get('ipAddresses') or new_list),
            'ip_group': updated}


# --- service tags ---------------------------------------------------------------------------

def get_service_tag(config, params):
    client = _client(config)
    return client.get('/subscriptions/{0}/providers/Microsoft.Network/locations/{1}/serviceTags'.format(
        client.subscription_id, params['location']))


# --- generic ARM call -----------------------------------------------------------------------

def execute_api_request(config, params):
    client = _client(config)
    status, body = client.request(params['method'], params['endpoint'], params=params.get('params'),
                                  body=parse_body(params.get('body')), api_version=params.get('api_version'))
    return {'status_code': status, 'body': body}


def check_health(config):
    client = _client(config)
    firewalls = client.get(client.rg_path('azureFirewalls')) or {}
    return {'connected': True, 'subscription_id': client.subscription_id,
            'resource_group_name': client.resource_group_name,
            'firewall_count': len(firewalls.get('value') or [])}


operations = {
    'get_firewall': get_firewall,
    'delete_firewall': delete_firewall,
    'update_firewall_tags': update_firewall_tags,
    'list_learned_prefixes': list_learned_prefixes,
    'get_firewalls_list': get_firewalls_list,
    'get_firewall_policy': get_firewall_policy,
    'delete_firewall_policy': delete_firewall_policy,
    'update_firewall_policy_tags': update_firewall_policy_tags,
    'get_firewall_policies': get_firewall_policies,
    'get_firewall_policy_rule_collection': get_firewall_policy_rule_collection,
    'delete_firewall_policy_rule_collection': delete_firewall_policy_rule_collection,
    'get_firewall_policy_rule_collection_groups': get_firewall_policy_rule_collection_groups,
    'get_ip_group': get_ip_group,
    'delete_ip_group': delete_ip_group,
    'get_all_ip_group': get_all_ip_group,
    'get_service_tag': get_service_tag,
    'block_ip': block_ip,
    'unblock_ip': unblock_ip,
    'execute_api_request': execute_api_request,
}
