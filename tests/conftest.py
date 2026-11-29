"""Offline test harness for the Azure Firewall v2 connector.

No network: the connector's HTTP session is replaced by a router that answers from fixtures/live (and
fixtures/synthetic). A test sets the routes it needs with ``arm.route(method, path_suffix, status, body)``;
any call that matches no route fails the test, so the tests cannot silently hit Azure.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import requests

from fixtures.loader import load_connector

REPO = Path(__file__).resolve().parent.parent
LIVE = REPO / "fixtures" / "live"
SYNTH = REPO / "fixtures" / "synthetic"

azfw = load_connector()
from azfw import connections  # noqa: E402
from azfw.connector import AzureFirewallV2  # noqa: E402

CONFIG = {
    "resource": "https://management.azure.com",
    "authority_host": "https://login.example.test",
    "tenant_id": "00000000-0000-0000-0000-000000000000",
    "client_id": "11111111-1111-1111-1111-111111111111",
    "client_secret": "offline-test-secret",
    "subscription_id": "00000000-0000-0000-0000-000000000000",
    "resource_group_name": "rg-example",
    "api_version": "2024-05-01",
    "verify_ssl": True,
}


def load_mock(op: str):
    return json.loads((LIVE / (op + ".json")).read_text())


def load_error(op: str) -> dict:
    return json.loads((LIVE / "errors" / (op + ".json")).read_text())


def parse_error_text(text: str) -> tuple[int, dict]:
    """'404: ResourceNotFound: message' -> (404, {'error': {...}}) as ARM would send it."""
    status_text, _, rest = text.partition(": ")
    code, _, message = rest.partition(": ")
    if not message:
        return int(status_text), {"error": {"code": "Error", "message": rest}}
    return int(status_text), {"error": {"code": code, "message": message}}


class FakeResponse:
    def __init__(self, status: int, body=None, headers=None):
        self.status_code = status
        self.reason = {200: "OK", 202: "Accepted", 204: "No Content", 400: "Bad Request", 401: "Unauthorized",
                       403: "Forbidden", 404: "Not Found", 429: "Too Many Requests"}.get(status, "Status")
        self.headers = headers or {"Content-Type": "application/json"}
        if body is None:
            self.text = ""
        elif isinstance(body, str):
            self.text = body
        else:
            self.text = json.dumps(body)

    @property
    def ok(self) -> bool:
        return self.status_code < 400

    def json(self):
        return json.loads(self.text)


class Arm:
    """Routes table plus a call log. Routes match on method and a regex over the URL path."""

    def __init__(self):
        self.routes: list[tuple[str, re.Pattern, list[FakeResponse]]] = []
        self.calls: list[tuple[str, str, dict, object]] = []
        self.token_calls = 0
        self.token_status = 200

    def route(self, method: str, path_pattern: str, *responses):
        """Responses are returned in order; the last one repeats. Each is (status, body) or a FakeResponse."""
        built = []
        for item in responses:
            if isinstance(item, FakeResponse):
                built.append(item)
            else:
                status, body = item
                built.append(FakeResponse(status, body))
        self.routes.append((method.upper(), re.compile(path_pattern), built))

    def answer(self, method: str, url: str, params: dict | None, body=None) -> FakeResponse:
        path = url.split("://", 1)[-1].split("/", 1)[-1]
        path = "/" + path
        self.calls.append((method, path, params or {}, body))
        for route_method, pattern, responses in self.routes:
            if route_method == method and pattern.search(path):
                if len(responses) > 1:
                    return responses.pop(0)
                return responses[0]
        raise AssertionError("unexpected ARM call: %s %s" % (method, path))


@pytest.fixture(autouse=True)
def _reset_state(monkeypatch):
    connections._token_cache.clear()
    monkeypatch.setattr(connections, "RETRY_SLEEP", 0)


@pytest.fixture
def arm(monkeypatch):
    fake = Arm()

    def token_post(self, url, data=None, verify=None, timeout=None, **kwargs):
        fake.token_calls += 1
        if fake.token_status != 200:
            return FakeResponse(fake.token_status, {"error": "invalid_client",
                                                   "error_description": "AADSTS7000215: invalid client secret"})
        return FakeResponse(200, {"access_token": "offline-token", "expires_in": 3600})

    def request(self, method, url, params=None, headers=None, json=None, verify=None, timeout=None, **kwargs):
        return fake.answer(method, url, params, json)

    monkeypatch.setattr(requests.Session, "post", token_post)
    monkeypatch.setattr(requests.Session, "request", request)
    return fake


@pytest.fixture
def connector():
    return AzureFirewallV2()


@pytest.fixture
def config():
    return dict(CONFIG)
