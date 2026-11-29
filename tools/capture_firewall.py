"""Capture live Azure Firewall responses and write sanitised mocks into fixtures/.

Runs every operation through the connector's own code against a real subscription, then writes:

  fixtures/live/<operation>.json           the connector output for a successful call
  fixtures/live/errors/<operation>.json    the ConnectorError text for a failing call (one per operation)
  fixtures/live/status/<code>.json         one error per status class (400, 401, 403, 404)

Everything is scrubbed before it is written: subscription and tenant IDs become zeros, resource names
become example names, GUIDs and non-documentation IPv4 addresses are replaced with stable placeholders,
and timestamps are fixed. The raw responses are never written to disk.

Usage (credentials are read from the environment and never printed):
  envrun <env-file> -- python tools/capture_firewall.py capture
  envrun <env-file> -- python tools/capture_firewall.py record <box-results.json>   # delete ops

Environment: M365_TENANT_ID, M365_CLIENT_ID, M365_CLIENT_SECRET (trial app), optional AZ_RESOURCE_GROUP
(default rg-example), AZ_OTHER_RESOURCE_GROUP (a group the trial app cannot read, for the 403 probe), and the
resource name overrides AZ_FIREWALL_NAME, AZ_FIREWALL_POLICY_NAME, AZ_IP_GROUP_NAME, AZ_RULE_GROUP_NAME,
AZ_PUBLIC_IP_NAME, AZ_VNET. The subscription comes from the signed-in az CLI account.
"""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from fixtures.loader import load_connector  # noqa: E402

FIXTURES = REPO / "fixtures"
PLACEHOLDER_SUB = "00000000-0000-0000-0000-000000000000"
RG = os.environ.get("AZ_RESOURCE_GROUP", "rg-example")
OTHER_RG_REAL = os.environ.get("AZ_OTHER_RESOURCE_GROUP", "rg-other-example")  # read-only 403 probe
FIREWALL = os.environ.get("AZ_FIREWALL_NAME", "afw-example")
POLICY = os.environ.get("AZ_FIREWALL_POLICY_NAME", "fwp-example")
IP_GROUP = os.environ.get("AZ_IP_GROUP_NAME", "ipg-example")
RULE_GROUP = os.environ.get("AZ_RULE_GROUP_NAME", "rcg-example")
PUBLIC_IP = os.environ.get("AZ_PUBLIC_IP_NAME", "pip-example")
VNET = os.environ.get("AZ_VNET", "vnet-example")
TEST_IPS = "203.0.113.210, 203.0.113.0/24"

# Real resource names -> example names (longest first so prefixes do not collide).
# Real names come from the environment; the scrubber replaces them with the example names above.
NAME_MAP = {
    RG: "rg-example",
    OTHER_RG_REAL: "rg-other-example",
    FIREWALL: "afw-example",
    POLICY: "fwp-example",
    IP_GROUP: "ipg-example",
    RULE_GROUP: "rcg-example",
    PUBLIC_IP: "pip-example",
    VNET: "vnet-example",
}
NAME_MAP = {real: example for real, example in NAME_MAP.items() if real != example}
DOC_NETS = ("203.0.113.", "198.51.100.", "192.0.2.")
GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")


class Scrubber:
    def __init__(self, sub: str, tenant: str):
        self.sub, self.tenant = sub, tenant
        self.guids: dict[str, str] = {sub: PLACEHOLDER_SUB, tenant: PLACEHOLDER_SUB}
        self.ips: dict[str, str] = {}

    def _guid(self, match: re.Match) -> str:
        value = match.group(0)
        if value not in self.guids:
            self.guids[value] = "00000000-0000-0000-0000-%012d" % (len(self.guids))
        return self.guids[value]

    def _ip(self, match: re.Match) -> str:
        value = match.group(0)
        if value.startswith(DOC_NETS):
            return value
        if value not in self.ips:
            self.ips[value] = "203.0.113.%d" % (100 + len(self.ips))
        return self.ips[value]

    def text(self, value: str) -> str:
        for real, example in NAME_MAP.items():
            value = value.replace(real, example)
        value = GUID.sub(self._guid, value)
        value = IPV4.sub(self._ip, value)
        return ISO_TIME.sub("2026-01-01T00:00:00.0000000Z", value)

    def obj(self, value):
        if isinstance(value, dict):
            return {self.text(str(k)): self.obj(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.obj(v) for v in value]
        if isinstance(value, str):
            return self.text(value)
        return value


def az_subscription() -> str:
    result = subprocess.run(["az", "account", "show", "--query", "id", "-o", "tsv"],
                            capture_output=True, text=True, check=True)
    return result.stdout.strip()


def make_config(connector_mod, secret_override=None, api_version=None) -> dict:
    return {
        "resource": "https://management.azure.com",
        "tenant_id": os.environ["M365_TENANT_ID"],
        "client_id": os.environ["M365_CLIENT_ID"],
        "client_secret": secret_override or os.environ["M365_CLIENT_SECRET"],
        "subscription_id": SUB,
        "resource_group_name": RG,
        "api_version": api_version or "2024-05-01",
        "verify_ssl": True,
    }


# The success scenarios: operation -> params. Order matters for the IP block round trip.
SUCCESS = [
    ("get_firewall", {"firewall_name": FIREWALL}),
    ("get_firewalls_list", {"fetch_using": "Resource Group"}),
    ("update_firewall_tags", {"firewall_name": FIREWALL, "tags": {"lab-role": "soar-test"}}),
    ("list_learned_prefixes", {"firewall_name": FIREWALL}),
    ("get_firewall_policy", {"firewall_policy_name": POLICY}),
    ("get_firewall_policies", {"fetch_using": "Resource Group"}),
    ("update_firewall_policy_tags", {"firewall_policy_name": POLICY, "tags": {"lab-role": "soar-test"}}),
    ("get_firewall_policy_rule_collection", {"firewall_policy_name": POLICY, "rule_collection_group_name": RULE_GROUP}),
    ("get_firewall_policy_rule_collection_groups", {"firewall_policy_name": POLICY}),
    ("get_ip_group", {"ip_group_name": IP_GROUP}),
    ("get_all_ip_group", {"fetch_using": "Resource Group"}),
    ("get_service_tag", {"location": "eastus"}),
    ("block_ip", {"ip_group_name": IP_GROUP, "ips": TEST_IPS}),
    ("block_ip", {"ip_group_name": IP_GROUP, "ips": TEST_IPS}),
    ("unblock_ip", {"ip_group_name": IP_GROUP, "ips": TEST_IPS}),
    ("unblock_ip", {"ip_group_name": IP_GROUP, "ips": TEST_IPS}),
    ("execute_api_request", {"method": "GET", "endpoint": "/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Network/ipGroups/%s" % ("{sub}", RG, IP_GROUP)}),
]

# Failure scenarios: a live refusal from ARM (or Entra ID) for each operation.
# Each failure case: operation -> (operation, params, resource group override or None). ARM answers DELETE on
# a missing name with 204 (no error), so the delete cases point at a resource group that does not exist, and
# the list cases read a resource group the trial app has no role on (a read-only probe).
MISSING_RG = "rg-example-missing"
OTHER_RG = OTHER_RG_REAL  # read-only probe of a resource group the trial app has no role on
FAILURE = {
    "get_firewall": ("get_firewall", {"firewall_name": "afw-does-not-exist"}, None),
    "delete_firewall": ("delete_firewall", {"firewall_name": "afw-does-not-exist"}, MISSING_RG),
    "update_firewall_tags": ("update_firewall_tags", {"firewall_name": "afw-does-not-exist", "tags": {"a": "b"}}, None),
    "list_learned_prefixes": ("list_learned_prefixes", {"firewall_name": "afw-does-not-exist"}, None),
    "get_firewalls_list": ("get_firewalls_list", {"fetch_using": "Resource Group"}, OTHER_RG),
    "get_firewall_policy": ("get_firewall_policy", {"firewall_policy_name": "fwp-does-not-exist"}, None),
    "delete_firewall_policy": ("delete_firewall_policy", {"firewall_policy_name": "fwp-does-not-exist"}, MISSING_RG),
    "update_firewall_policy_tags": ("update_firewall_policy_tags", {"firewall_policy_name": "fwp-does-not-exist", "tags": {"a": "b"}}, None),
    "get_firewall_policies": ("get_firewall_policies", {"fetch_using": "Resource Group"}, OTHER_RG),
    "get_firewall_policy_rule_collection": ("get_firewall_policy_rule_collection", {"firewall_policy_name": POLICY, "rule_collection_group_name": "rcg-does-not-exist"}, None),
    "delete_firewall_policy_rule_collection": ("delete_firewall_policy_rule_collection", {"firewall_policy_name": POLICY, "rule_collection_group_name": "rcg bad name!"}, None),
    "get_firewall_policy_rule_collection_groups": ("get_firewall_policy_rule_collection_groups", {"firewall_policy_name": "fwp-does-not-exist"}, None),
    "get_ip_group": ("get_ip_group", {"ip_group_name": "ipg-does-not-exist"}, None),
    "delete_ip_group": ("delete_ip_group", {"ip_group_name": "ipg-does-not-exist"}, MISSING_RG),
    "get_all_ip_group": ("get_all_ip_group", {"fetch_using": "Resource Group"}, OTHER_RG),
    "get_service_tag": ("get_service_tag", {"location": "nowhere"}, None),
    "block_ip": ("block_ip", {"ip_group_name": "ipg-does-not-exist", "ips": "203.0.113.5"}, None),
    "unblock_ip": ("unblock_ip", {"ip_group_name": "ipg-does-not-exist", "ips": "203.0.113.5"}, None),
    "execute_api_request": ("execute_api_request", {"method": "PUT", "endpoint": "/subscriptions/{sub}/resourceGroups/%s/providers/Microsoft.Network/ipGroups/ipg-probe-invalid" % RG, "body": {"properties": "not-an-object"}}, None),
}

STATUS_FROM = {"400": "execute_api_request", "401": None, "403": "get_firewalls_list", "404": "get_ip_group"}

SUB = ""


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def capture() -> None:
    global SUB
    connector_mod = load_connector()
    from azfw.connector import AzureFirewallV2  # noqa: E402
    SUB = az_subscription()
    scrub = Scrubber(SUB, os.environ["M365_TENANT_ID"])
    connector = AzureFirewallV2()
    config = make_config(connector_mod)
    written = set()
    for operation, params in SUCCESS:
        params = json.loads(json.dumps(params).replace("{sub}", SUB))
        result = connector.execute(config, operation, params)
        if operation not in written:  # the first call is the success mock (block_ip: the change, not the no-op)
            write_json(FIXTURES / "live" / (operation + ".json"), scrub.obj(result))
            written.add(operation)
        print("ok", operation, "changed=%s" % result.get("changed") if "changed" in result else "")

    for operation, (op, params, rg_override) in FAILURE.items():
        params = json.loads(json.dumps(params).replace("{sub}", SUB))
        case_config = dict(config, resource_group_name=rg_override) if rg_override else config
        try:
            connector.execute(case_config, op, params)
            print("NO ERROR for", operation, "(needs a different negative case)")
            continue
        except Exception as error:  # ConnectorError from the connector
            text = scrub.text(str(error))
            status = re.match(r"(\d{3}):", text)
            write_json(FIXTURES / "live" / "errors" / (operation + ".json"),
                       {"source": "live", "status": int(status.group(1)) if status else None, "error": text})
            print("err", operation, text[:90])

    # status-class mocks, from the operations named in STATUS_FROM
    for code in ("403", "404", "400"):
        op = STATUS_FROM[code]
        if op:
            params = json.loads(json.dumps(dict(FAILURE[op][1])).replace("{sub}", SUB))
            status_config = dict(config, resource_group_name=FAILURE[op][2]) if FAILURE[op][2] else config
            try:
                connector.execute(status_config, op, params)
            except Exception as error:
                write_json(FIXTURES / "live" / "status" / (code + ".json"),
                           {"source": "live", "status": int(code), "error": scrub.text(str(error))})
    # 401: wrong client secret, refused by Entra ID before any ARM call
    bad = make_config(connector_mod, secret_override="wrong-secret-for-capture")
    try:
        connector.execute(bad, "get_firewall", {"firewall_name": FIREWALL})
    except Exception as error:
        write_json(FIXTURES / "live" / "status" / "401.json",
                   {"source": "live", "status": 401, "error": scrub.text(str(error))})
    print("captured")


def record(path: str) -> None:
    """Write success mocks for the delete operations from a live run's results.

    The delete operations destroy the lab objects, so they run once on box 159 at the end of the live
    window. The box run saves {operation: output} as JSON in the scratchpad; this scrubs and stores it.
    """
    global SUB
    SUB = az_subscription()
    scrub = Scrubber(SUB, os.environ["M365_TENANT_ID"])
    results = json.loads(Path(path).read_text())
    for operation, output in results.items():
        write_json(FIXTURES / "live" / (operation + ".json"), scrub.obj(output))
        print("recorded", operation)


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "capture":
        capture()
    elif len(sys.argv) == 3 and sys.argv[1] == "record":
        record(sys.argv[2])
    else:
        sys.exit(__doc__)
