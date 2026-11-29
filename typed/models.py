"""Pydantic models for every Azure Firewall v2 operation: the input a playbook sends and the output it gets.

``OPERATION_MODELS`` maps each operation to ``(InputModel, OutputModel)``. Output models allow extra keys
so an ARM field added later does not break a playbook; the nested ARM payloads stay as dicts where the
schema is large and Microsoft-owned.
"""
from __future__ import annotations

import ipaddress
import json
from typing import Any, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator


class _Model(BaseModel):
    model_config = ConfigDict(extra="allow")


# --- shared ---------------------------------------------------------------------------------

def _tags_from(value: Any) -> Any:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise ValueError("tags must be a JSON object")
    if not isinstance(value, dict) or not value:
        raise ValueError("tags must be a non-empty object of string keys and values")
    return {str(k): str(v) for k, v in value.items()}


def _ip_list(value: str) -> str:
    items = [item.strip() for item in str(value).split(",") if item.strip()]
    if not items:
        raise ValueError("ips must list at least one IPv4/IPv6 address or CIDR")
    for item in items:
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError("not an IP address or CIDR: " + item)
    return ", ".join(items)


# --- inputs ---------------------------------------------------------------------------------

class FirewallNameInput(_Model):
    firewall_name: str = Field(min_length=1, max_length=80)


class FirewallTagsInput(_Model):
    firewall_name: str = Field(min_length=1, max_length=80)
    tags: dict[str, str]

    @field_validator("tags", mode="before")
    @classmethod
    def _tags(cls, value: Any) -> Any:
        return _tags_from(value)


class FetchUsingInput(_Model):
    fetch_using: Literal["Subscription", "Resource Group"] = "Resource Group"


class PolicyNameInput(_Model):
    firewall_policy_name: str = Field(min_length=1, max_length=80)


class PolicyTagsInput(_Model):
    firewall_policy_name: str = Field(min_length=1, max_length=80)
    tags: dict[str, str]

    @field_validator("tags", mode="before")
    @classmethod
    def _tags(cls, value: Any) -> Any:
        return _tags_from(value)


class RuleCollectionGroupInput(_Model):
    firewall_policy_name: str = Field(min_length=1, max_length=80)
    rule_collection_group_name: str = Field(min_length=1, max_length=80)


class IpGroupNameInput(_Model):
    ip_group_name: str = Field(min_length=1, max_length=80)


class BlockIpInput(_Model):
    ip_group_name: str = Field(min_length=1, max_length=80)
    ips: str = Field(min_length=1)

    @field_validator("ips")
    @classmethod
    def _ips(cls, value: str) -> str:
        return _ip_list(value)


class LocationInput(_Model):
    location: str = Field(min_length=1, max_length=60, pattern=r"^[a-zA-Z0-9 ]+$")


class ExecuteApiRequestInput(_Model):
    method: Literal["GET", "PUT", "PATCH", "POST", "DELETE"] = "GET"
    endpoint: str = Field(min_length=1, description="Path under the ARM host, for example /subscriptions/.../resourceGroups/.../providers/...")
    params: Optional[dict[str, Any]] = None
    body: Optional[Union[dict[str, Any], str]] = None
    api_version: Optional[str] = None

    @field_validator("endpoint")
    @classmethod
    def _endpoint(cls, value: str) -> str:
        if not (value.startswith("/subscriptions/") or value.startswith("/providers/")):
            raise ValueError("endpoint must start with /subscriptions/ or /providers/")
        if "://" in value or ".." in value or "?" in value:
            raise ValueError("endpoint must be a plain ARM path (no host, no '..', no query string)")
        return value


# --- outputs --------------------------------------------------------------------------------

class ArmResource(_Model):
    id: Optional[str] = None
    name: Optional[str] = None
    type: Optional[str] = None
    location: Optional[str] = None
    etag: Optional[str] = None
    tags: Optional[dict[str, str]] = None
    properties: Optional[dict[str, Any]] = None


class ArmList(_Model):
    value: list[ArmResource] = Field(default_factory=list)
    nextLink: Optional[str] = None


class DeleteResult(_Model):
    name: str
    status_code: int
    deleted: bool


class BlockIpResult(_Model):
    ip_group_name: str
    changed: bool
    added: list[str] = Field(default_factory=list)
    already_present: list[str] = Field(default_factory=list)
    removed: list[str] = Field(default_factory=list)
    not_present: list[str] = Field(default_factory=list)
    ip_addresses: list[str] = Field(default_factory=list)
    ip_group: Optional[ArmResource] = None


class LearnedPrefixes(_Model):
    value: list[str] = Field(default_factory=list)


class ApiRequestResult(_Model):
    status_code: int
    body: Any = None


class HealthResult(_Model):
    connected: bool
    subscription_id: str
    resource_group_name: str
    firewall_count: int


# --- operation map --------------------------------------------------------------------------

OPERATION_MODELS: dict[str, tuple[type, type]] = {
    "get_firewall": (FirewallNameInput, ArmResource),
    "delete_firewall": (FirewallNameInput, DeleteResult),
    "update_firewall_tags": (FirewallTagsInput, ArmResource),
    "list_learned_prefixes": (FirewallNameInput, LearnedPrefixes),
    "get_firewalls_list": (FetchUsingInput, ArmList),
    "get_firewall_policy": (PolicyNameInput, ArmResource),
    "delete_firewall_policy": (PolicyNameInput, DeleteResult),
    "update_firewall_policy_tags": (PolicyTagsInput, ArmResource),
    "get_firewall_policies": (FetchUsingInput, ArmList),
    "get_firewall_policy_rule_collection": (RuleCollectionGroupInput, ArmResource),
    "delete_firewall_policy_rule_collection": (RuleCollectionGroupInput, DeleteResult),
    "get_firewall_policy_rule_collection_groups": (PolicyNameInput, ArmList),
    "get_ip_group": (IpGroupNameInput, ArmResource),
    "delete_ip_group": (IpGroupNameInput, DeleteResult),
    "get_all_ip_group": (FetchUsingInput, ArmList),
    "get_service_tag": (LocationInput, ArmList),
    "block_ip": (BlockIpInput, BlockIpResult),
    "unblock_ip": (BlockIpInput, BlockIpResult),
    "execute_api_request": (ExecuteApiRequestInput, ApiRequestResult),
}
