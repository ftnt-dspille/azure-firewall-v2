"""Azure Resource Manager client for the Azure Firewall v2 connector.

One client-credentials token (application permissions, scope ``<resource>/.default``) is cached in
process per (authority, tenant, client). Every ARM call goes through ``FirewallClient.request``, which
retries throttling and transient server errors and turns ARM error bodies into ``ConnectorError``
messages that start with the HTTP status code.
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Optional
from urllib.parse import urlsplit

import requests

from connectors.core.connector import ConnectorError, get_logger

logger = get_logger('azure-firewall-v2')

DEFAULT_AUTHORITY = 'https://login.microsoftonline.com'
DEFAULT_RESOURCE = 'https://management.azure.com'
DEFAULT_API_VERSION = '2024-05-01'
RETRY_STATUS = (429, 500, 502, 503, 504)
MAX_ATTEMPTS = 4
BUSY_ATTEMPTS = 24  # ARM 'in-progress' conflicts: poll for up to about two minutes
RETRY_SLEEP = 5  # seconds between retries; the offline tests set it to 0
TOKEN_SKEW_SECONDS = 60

_token_cache: dict[tuple, tuple[str, float]] = {}  # keyed by authority, tenant, client and secret digest


def as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return True
    return str(value).strip().lower() not in ('false', '0', 'no', 'off', '')


def override_base(value, default: str, label: str) -> str:
    """The base URL of an optional override field. Empty means the real service (``default``); anything else
    must be an http(s) URL with no credentials, query or fragment, so a mock server or proxy can stand in."""
    value = str(value or '').strip()
    if not value:
        return default
    try:
        parts = urlsplit(value)
        valid = (parts.scheme in ('http', 'https') and bool(parts.hostname) and not parts.username
                 and not parts.password and not parts.query and not parts.fragment)
    except ValueError:
        valid = False
    if not valid:
        raise ConnectorError('%s must be an http or https URL without credentials, query or fragment: %r'
                             % (label, value))
    return value.rstrip('/')


def normalize_host(value: Optional[str], default: str) -> str:
    host = (value or default).strip().rstrip('/')
    if not host.startswith(('https://', 'http://')):
        host = 'https://' + host
    return host.replace('http://', 'https://', 1)


def _error_text(status: int, response: requests.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict):
        error = body.get('error')
        if isinstance(error, dict):
            return '{0}: {1}: {2}'.format(status, error.get('code'), error.get('message'))
        if body.get('error_description'):
            return '{0}: {1}: {2}'.format(status, body.get('error'), body.get('error_description'))
    text = (response.text or '').strip()
    if text:
        return '{0}: {1}'.format(status, text[:300])
    return '{0}: {1}'.format(status, response.reason or 'error')


class FirewallClient:
    """Holds one connector configuration and performs ARM calls for it."""

    def __init__(self, config: dict):
        missing = [key for key in ('tenant_id', 'client_id', 'client_secret', 'subscription_id',
                                   'resource_group_name') if not config.get(key)]
        if missing:
            raise ConnectorError('Configuration is missing: ' + ', '.join(missing))
        self.tenant_id = str(config['tenant_id']).strip()
        self.client_id = str(config['client_id']).strip()
        self.client_secret = config['client_secret']
        self.subscription_id = str(config['subscription_id']).strip()
        self.resource_group_name = str(config['resource_group_name']).strip()
        self.resource = normalize_host(config.get('resource'), DEFAULT_RESOURCE)
        self.authority = normalize_host(config.get('authority_host'), DEFAULT_AUTHORITY)
        # The token scope names the real ARM audience; the override only moves where calls are sent.
        self.scope_resource = self.resource
        # Optional overrides (empty = the real Azure hosts) so a mock server can stand in for demos and tests.
        self.resource = override_base(config.get('api_base_url'), self.resource, 'API base URL (override)')
        self.authority = override_base(config.get('auth_base_url'), self.authority, 'Authority base URL (override)')
        self.api_version = (config.get('api_version') or DEFAULT_API_VERSION).strip()
        self.verify_ssl = as_bool(config.get('verify_ssl'))
        self.timeout = int(config.get('timeout') or 60)
        self.session = requests.Session()

    # -- paths -----------------------------------------------------------------
    def rg_path(self, kind: str, name: Optional[str] = None) -> str:
        path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Network/{2}'.format(
            self.subscription_id, self.resource_group_name, kind)
        return path + ('/' + name if name else '')

    def sub_path(self, kind: str, name: Optional[str] = None) -> str:
        path = '/subscriptions/{0}/providers/Microsoft.Network/{1}'.format(self.subscription_id, kind)
        return path + ('/' + name if name else '')

    # -- auth ------------------------------------------------------------------
    def get_token(self) -> str:
        secret_digest = hashlib.sha256(str(self.client_secret).encode()).hexdigest()
        key = (self.authority, self.tenant_id.lower(), self.client_id.lower(), secret_digest)
        cached = _token_cache.get(key)
        if cached and time.time() < cached[1] - TOKEN_SKEW_SECONDS:
            return cached[0]
        url = '{0}/{1}/oauth2/v2.0/token'.format(self.authority, self.tenant_id)
        data = {'grant_type': 'client_credentials', 'client_id': self.client_id,
                'client_secret': self.client_secret, 'scope': self.scope_resource + '/.default'}
        try:
            response = self.session.post(url, data=data, verify=self.verify_ssl, timeout=self.timeout)
        except requests.exceptions.RequestException as error:
            raise ConnectorError('Could not reach the Entra ID token endpoint: {0}'.format(error))
        if response.status_code != 200:
            raise ConnectorError(_error_text(response.status_code, response))
        payload = response.json()
        token = payload.get('access_token')
        if not token:
            raise ConnectorError('Entra ID returned no access token')
        _token_cache[key] = (token, time.time() + float(payload.get('expires_in', 3600)))
        return token

    # -- ARM -------------------------------------------------------------------
    def request(self, method: str, path: str, params: Optional[dict] = None,
                body: Any = None, api_version: Optional[str] = None) -> tuple[int, Any]:
        """Return (status, parsed body or None). Raises ConnectorError for any status >= 400."""
        query = {'api-version': api_version or self.api_version}
        query.update(params or {})
        url = self.resource + path
        attempt = 0
        busy = 0
        while True:
            attempt += 1
            headers = {'Authorization': 'Bearer ' + self.get_token(), 'Content-Type': 'application/json'}
            try:
                response = self.session.request(method, url, params=query, headers=headers, json=body,
                                                verify=self.verify_ssl, timeout=self.timeout)
            except requests.exceptions.RequestException as error:
                if attempt >= MAX_ATTEMPTS:
                    raise ConnectorError('ARM request failed: {0}'.format(error))
                time.sleep(RETRY_SLEEP)
                continue
            if self._in_progress(response) and busy < BUSY_ATTEMPTS:
                # ARM refuses writes while an earlier write to the same resource or its parent is still
                # provisioning ("Previous request in-progress"). Wait and send again.
                busy += 1
                time.sleep(RETRY_SLEEP)
                continue
            if response.status_code in RETRY_STATUS and attempt < MAX_ATTEMPTS:
                logger.warning('ARM returned %s, retrying', response.status_code)
                time.sleep(RETRY_SLEEP)
                continue
            break
        if response.status_code >= 400:
            raise ConnectorError(_error_text(response.status_code, response))
        if not response.text:
            return response.status_code, None
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, {'text': response.text}

    @staticmethod
    def _in_progress(response: requests.Response) -> bool:
        text = (response.text or '').lower()
        return response.status_code in (400, 409) and ('in-progress' in text or 'updatingordeleting' in text)

    def get(self, path: str, params: Optional[dict] = None) -> Any:
        return self.request('GET', path, params=params)[1]

    def put(self, path: str, body: Any) -> Any:
        return self.request('PUT', path, body=body)[1]

    def patch(self, path: str, body: Any) -> Any:
        return self.request('PATCH', path, body=body)[1]

    def delete(self, path: str) -> int:
        return self.request('DELETE', path)[0]

    def post(self, path: str, body: Any = None) -> Any:
        return self.request('POST', path, body=body)[1]


def parse_body(value: Any) -> Any:
    """A body may arrive as a dict or as a JSON string (playbook text fields)."""
    if isinstance(value, str):
        if not value.strip():
            return None
        try:
            return json.loads(value)
        except ValueError:
            raise ConnectorError('body is not valid JSON')
    return value
