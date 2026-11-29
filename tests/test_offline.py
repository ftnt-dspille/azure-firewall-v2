"""Offline tests: every operation against its live mock, its error mock, and the branches that matter.

The HTTP layer is the router in conftest.py; no test touches the network.
"""
from __future__ import annotations

import json

import pytest
from pydantic import ValidationError  # noqa: F401  (documents the input contract)

from azfw.connector import AzureFirewallV2  # noqa: F401
from azfw.connections import FirewallClient
from azfw.operations import _canonical
from azfw.typed.models import OPERATION_MODELS

from tests.conftest import FakeResponse, load_error, load_mock, parse_error_text

from connectors.core.connector import ConnectorError  # the stub from fixtures/loader

FW = "afw-example"
POLICY = "fwp-example"
RCG = "rcg-example"
IPG = "ipg-example"
RG_BASE = "/resourceGroups/rg-example/providers/Microsoft.Network/"
SUB_BASE = "/providers/Microsoft.Network/"


def _params(op: str) -> dict:
    return {
        "get_firewall": {"firewall_name": FW},
        "delete_firewall": {"firewall_name": FW},
        "update_firewall_tags": {"firewall_name": FW, "tags": {"lab-role": "soar-test"}},
        "list_learned_prefixes": {"firewall_name": FW},
        "get_firewalls_list": {"fetch_using": "Resource Group"},
        "get_firewall_policy": {"firewall_policy_name": POLICY},
        "delete_firewall_policy": {"firewall_policy_name": POLICY},
        "update_firewall_policy_tags": {"firewall_policy_name": POLICY, "tags": {"lab-role": "soar-test"}},
        "get_firewall_policies": {"fetch_using": "Resource Group"},
        "get_firewall_policy_rule_collection": {"firewall_policy_name": POLICY, "rule_collection_group_name": RCG},
        "delete_firewall_policy_rule_collection": {"firewall_policy_name": POLICY, "rule_collection_group_name": RCG},
        "get_firewall_policy_rule_collection_groups": {"firewall_policy_name": POLICY},
        "get_ip_group": {"ip_group_name": IPG},
        "delete_ip_group": {"ip_group_name": IPG},
        "get_all_ip_group": {"fetch_using": "Resource Group"},
        "get_service_tag": {"location": "eastus"},
        "block_ip": {"ip_group_name": IPG, "ips": "203.0.113.210"},
        "unblock_ip": {"ip_group_name": IPG, "ips": "203.0.113.210"},
        "execute_api_request": {"method": "GET", "endpoint": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-example/providers/Microsoft.Network/ipGroups/" + IPG},
    }[op]


# operation -> (method, path regex, status, body source) for the success mock
def _success_routes(op: str):
    mock = load_mock(op)
    rg = r"resourceGroups/rg-example/providers/Microsoft\.Network/"
    table = {
        "get_firewall": [("GET", rg + "azureFirewalls/" + FW, (200, mock))],
        "delete_firewall": [("DELETE", rg + "azureFirewalls/" + FW, (mock.get("status_code", 202), None))],
        "update_firewall_tags": [("GET", rg + "azureFirewalls/" + FW, (200, {"tags": {}})),
                                 ("PATCH", rg + "azureFirewalls/" + FW, (200, mock))],
        "list_learned_prefixes": [("POST", rg + "azureFirewalls/" + FW + "/learnedIPPrefixes", (200, mock))],
        "get_firewalls_list": [("GET", rg + "azureFirewalls$", (200, mock))],
        "get_firewall_policy": [("GET", rg + "firewallPolicies/" + POLICY + "$", (200, mock))],
        "delete_firewall_policy": [("DELETE", rg + "firewallPolicies/" + POLICY + "$", (mock.get("status_code", 202), None))],
        "update_firewall_policy_tags": [("GET", rg + "firewallPolicies/" + POLICY + "$", (200, {"tags": {}})),
                                        ("PATCH", rg + "firewallPolicies/" + POLICY + "$", (200, mock))],
        "get_firewall_policies": [("GET", rg + "firewallPolicies$", (200, mock))],
        "get_firewall_policy_rule_collection": [("GET", rg + "firewallPolicies/" + POLICY + "/ruleCollectionGroups/" + RCG + "$", (200, mock))],
        "delete_firewall_policy_rule_collection": [("DELETE", rg + "firewallPolicies/" + POLICY + "/ruleCollectionGroups/" + RCG + "$", (mock.get("status_code", 202), None))],
        "get_firewall_policy_rule_collection_groups": [("GET", rg + "firewallPolicies/" + POLICY + "/ruleCollectionGroups$", (200, mock))],
        "get_ip_group": [("GET", rg + "ipGroups/" + IPG + "$", (200, mock))],
        "delete_ip_group": [("DELETE", rg + "ipGroups/" + IPG + "$", (mock.get("status_code", 202), None))],
        "get_all_ip_group": [("GET", rg + "ipGroups$", (200, mock))],
        "get_service_tag": [("GET", r"locations/eastus/serviceTags$", (200, mock))],
        "execute_api_request": [("GET", rg + "ipGroups/" + IPG + "$", (200, mock.get("body", mock)))],
    }
    return table.get(op, [])


SIMPLE_OPS = [op for op in OPERATION_MODELS if op not in ("block_ip", "unblock_ip", "execute_api_request")]


@pytest.mark.parametrize("op", SIMPLE_OPS)
def test_operation_returns_its_live_mock(op, arm, connector, config):
    for method, pattern, response in _success_routes(op):
        arm.route(method, pattern, response)
    result = connector.execute(config, op, _params(op))
    assert result == load_mock(op), op


@pytest.mark.parametrize("op", SIMPLE_OPS)
def test_operation_error_mock_surfaces_the_arm_error(op, arm, connector, config):
    error = load_error(op)
    status, body = parse_error_text(error["error"])
    arm.route("GET", ".*", (status, body))
    arm.route("DELETE", ".*", (status, body))
    arm.route("PATCH", ".*", (status, body))
    arm.route("PUT", ".*", (status, body))
    arm.route("POST", ".*", (status, body))
    with pytest.raises(ConnectorError) as raised:
        connector.execute(config, op, _params(op) if op not in ("get_firewall_policy_rule_collection",) else
                          {"firewall_policy_name": POLICY, "rule_collection_group_name": "rcg-missing"})
    assert str(raised.value).startswith(str(status) + ":"), str(raised.value)


def test_block_ip_adds_a_new_address_and_writes_the_group(arm, connector, config):
    group = load_mock("get_ip_group")
    arm.route("GET", r"ipGroups/" + IPG + "$", (200, group))
    updated = json.loads(json.dumps(group))
    updated["properties"]["ipAddresses"] = group["properties"]["ipAddresses"] + ["203.0.113.210"]
    arm.route("PUT", r"ipGroups/" + IPG + "$", (200, updated))
    result = connector.execute(config, "block_ip", {"ip_group_name": IPG, "ips": "203.0.113.210"})
    assert result["changed"] is True and result["added"] == ["203.0.113.210"]
    put = [c for c in arm.calls if c[0] == "PUT"][0]
    assert put[3]["properties"]["ipAddresses"][-1] == "203.0.113.210"
    assert put[3]["location"] == group["location"]


def test_block_ip_already_present_sends_no_put(arm, connector, config):
    group = load_mock("get_ip_group")
    existing = group["properties"]["ipAddresses"][0]
    arm.route("GET", r"ipGroups/" + IPG + "$", (200, group))
    result = connector.execute(config, "block_ip", {"ip_group_name": IPG, "ips": existing})
    assert result["changed"] is False and result["already_present"] == [existing]
    assert not [c for c in arm.calls if c[0] == "PUT"]


def test_block_ip_treats_a_host_and_its_cidr_as_different_entries(arm, connector, config):
    assert _canonical("203.0.113.5") == "203.0.113.5"
    assert _canonical("203.0.113.5/32") == "203.0.113.5/32"
    group = load_mock("get_ip_group")
    arm.route("GET", r"ipGroups/" + IPG + "$", (200, group))
    arm.route("PUT", r"ipGroups/" + IPG + "$", (200, group))
    result = connector.execute(config, "block_ip", {"ip_group_name": IPG, "ips": "203.0.113.0/24, 203.0.113.0/24"})
    assert result["added"] == ["203.0.113.0/24"]


def test_unblock_ip_removes_and_reports_absent_addresses(arm, connector, config):
    group = load_mock("get_ip_group")
    present = group["properties"]["ipAddresses"][0]
    arm.route("GET", r"ipGroups/" + IPG + "$", (200, group))
    arm.route("PUT", r"ipGroups/" + IPG + "$", (200, group))
    result = connector.execute(config, "unblock_ip", {"ip_group_name": IPG, "ips": present + ", 198.51.100.9"})
    assert result["changed"] is True
    assert result["removed"] == [present]
    assert result["not_present"] == ["198.51.100.9"]


def test_unblock_ip_when_nothing_matches_sends_no_put(arm, connector, config):
    group = load_mock("get_ip_group")
    arm.route("GET", r"ipGroups/" + IPG + "$", (200, group))
    result = connector.execute(config, "unblock_ip", {"ip_group_name": IPG, "ips": "198.51.100.9"})
    assert result["changed"] is False and result["not_present"] == ["198.51.100.9"]
    assert not [c for c in arm.calls if c[0] == "PUT"]


def test_invalid_ip_is_refused_before_any_arm_call(arm, connector, config):
    with pytest.raises(ConnectorError, match="not an IP address or CIDR"):
        connector.execute(config, "block_ip", {"ip_group_name": IPG, "ips": "not-an-ip"})
    assert arm.calls == []


def test_empty_ip_list_is_refused(arm, connector, config):
    with pytest.raises(ConnectorError):
        connector.execute(config, "block_ip", {"ip_group_name": IPG, "ips": " , "})
    assert arm.calls == []


def test_update_tags_keeps_existing_keys(arm, connector, config):
    arm.route("GET", r"firewallPolicies/" + POLICY + "$", (200, {"tags": {"owner": "soc"}}))
    arm.route("PATCH", r"firewallPolicies/" + POLICY + "$", (200, load_mock("update_firewall_policy_tags")))
    connector.execute(config, "update_firewall_policy_tags", {"firewall_policy_name": POLICY,
                                                              "tags": {"lab-role": "soar-test"}})
    patch = [c for c in arm.calls if c[0] == "PATCH"][0]
    assert patch[3] == {"tags": {"owner": "soc", "lab-role": "soar-test"}}


def test_tags_accept_a_json_string(arm, connector, config):
    arm.route("GET", r"azureFirewalls/" + FW + "$", (200, {"tags": None}))
    arm.route("PATCH", r"azureFirewalls/" + FW + "$", (200, load_mock("update_firewall_tags")))
    connector.execute(config, "update_firewall_tags", {"firewall_name": FW, "tags": '{"a": "b"}'})
    assert [c for c in arm.calls if c[0] == "PATCH"][0][3] == {"tags": {"a": "b"}}


def test_delete_of_a_missing_resource_reports_not_deleted(arm, connector, config):
    arm.route("DELETE", r"azureFirewalls/" + FW + "$", (204, None))
    result = connector.execute(config, "delete_firewall", {"firewall_name": FW})
    assert result == {"name": FW, "status_code": 204, "deleted": False}


def test_execute_api_request_sends_body_from_a_json_string(arm, connector, config):
    arm.route("PUT", r"ipGroups/" + IPG + "$", (200, {"name": IPG}))
    result = connector.execute(config, "execute_api_request", {
        "method": "PUT", "endpoint": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-example/providers/Microsoft.Network/ipGroups/" + IPG,
        "body": '{"location": "eastus"}', "params": {"x": "1"}})
    assert result == {"status_code": 200, "body": {"name": IPG}}
    assert [c for c in arm.calls if c[0] == "PUT"][0][3] == {"location": "eastus"}


@pytest.mark.parametrize("endpoint", ["https://evil.example.test/x", "/subscriptions/x/../../y", "/other/root",
                                      "/subscriptions/x?api-version=1"])
def test_execute_api_request_refuses_non_arm_paths(endpoint, arm, connector, config):
    with pytest.raises(ConnectorError):
        connector.execute(config, "execute_api_request", {"method": "GET", "endpoint": endpoint})
    assert arm.calls == []


def test_throttling_is_retried_then_succeeds(arm, connector, config):
    group = load_mock("get_ip_group")
    arm.route("GET", r"ipGroups/" + IPG + "$", (429, {"error": {"code": "TooManyRequests", "message": "slow down"}}),
              (200, group))
    result = connector.execute(config, "get_ip_group", {"ip_group_name": IPG})
    assert result == group
    assert len([c for c in arm.calls if c[0] == "GET"]) == 2


def test_token_is_cached_across_calls(arm, connector, config):
    arm.route("GET", r"ipGroups/" + IPG + "$", (200, load_mock("get_ip_group")))
    connector.execute(config, "get_ip_group", {"ip_group_name": IPG})
    connector.execute(config, "get_ip_group", {"ip_group_name": IPG})
    assert arm.token_calls == 1


def test_wrong_secret_is_refused_by_entra_id(arm, connector, config):
    arm.token_status = 401
    with pytest.raises(ConnectorError) as raised:
        connector.execute(config, "get_ip_group", {"ip_group_name": IPG})
    assert str(raised.value).startswith("401:")


def test_unknown_operation_is_rejected(connector, config):
    with pytest.raises(ConnectorError, match="Unknown operation"):
        connector.execute(config, "not_an_operation", {})


def test_missing_configuration_is_reported():
    with pytest.raises(ConnectorError, match="missing"):
        FirewallClient({"tenant_id": "t"})


def test_health_counts_firewalls(arm, connector, config):
    arm.route("GET", r"azureFirewalls$", (200, load_mock("get_firewalls_list")))
    health = connector.check_health(config)
    assert health["connected"] is True
    assert health["firewall_count"] == len(load_mock("get_firewalls_list")["value"])


@pytest.mark.parametrize("status", ["400", "401", "403", "404"])
def test_status_mocks_are_well_formed(status):
    from tests.conftest import LIVE
    path = LIVE / "status" / (status + ".json")
    data = json.loads(path.read_text())
    assert data["status"] == int(status)
    assert data["error"].startswith(status + ":") or status == "401"


def test_arm_in_progress_conflict_is_retried_until_the_write_lands(arm, connector, config):
    group = load_mock("get_ip_group")
    conflict = {"error": {"code": "InProgress", "message": "Previous request in-progress. Try again later."}}
    arm.route("GET", r"ipGroups/" + IPG + "$", (200, group))
    arm.route("PUT", r"ipGroups/" + IPG + "$", (400, conflict), (400, conflict), (200, group))
    result = connector.execute(config, "unblock_ip", {"ip_group_name": IPG, "ips": group["properties"]["ipAddresses"][0]})
    assert result["changed"] is True
    assert len([c for c in arm.calls if c[0] == "PUT"]) == 3


def test_updating_or_deleting_conflict_is_retried(arm, connector, config):
    conflict = {"error": {"code": "FirewallPolicyDeleteNotAllowedWhenUpdatingOrDeleting", "message": "busy"}}
    arm.route("DELETE", r"ipGroups/" + IPG + "$", (400, conflict), (202, None))
    result = connector.execute(config, "delete_ip_group", {"ip_group_name": IPG})
    assert result["deleted"] is True
    assert len([c for c in arm.calls if c[0] == "DELETE"]) == 2
