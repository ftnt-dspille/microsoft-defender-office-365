"""Thin Microsoft Graph v1.0 client for the Defender for Office 365 connector.

- Bearer token from auth.get_token (refreshed once on a 401, or on a 403 whose body
  names a missing permission - a token minted before a consent change).
- Retries 429 and 503 honouring Retry-After (bounded).
- Only the Graph host is called; collections follow @odata.nextLink on that host only.
- Errors become ConnectorError with the HTTP status, the Graph error code and the message.
"""

from __future__ import annotations

import time
from urllib.parse import urlparse

import requests
from connectors.core.connector import ConnectorError, get_logger

from . import auth

logger = get_logger('microsoft-defender-office-365-v2')

MAX_PAGES = 50
MAX_RETRIES = 3


def graph_base(config: dict | None = None) -> str:
    return auth.graph_base_for(config)


def resolve_url(path_or_url: str, config: dict | None = None) -> str:
    """A full Graph URL, or a path under /v1.0. Any other host is refused."""
    text = str(path_or_url or '').strip()
    if not text:
        raise ConnectorError('Endpoint is required')
    if text.startswith('http://') or text.startswith('https://'):
        url = text
    else:
        url = graph_base(config) + ('' if text.startswith('/') else '/') + text
    base = urlparse(graph_base(config))
    parsed = urlparse(url)
    if parsed.netloc != base.netloc or parsed.scheme != base.scheme:
        raise ConnectorError('Refusing to call a host other than Microsoft Graph ({0})'.format(parsed.netloc))
    return url


def error_text(response: requests.Response) -> str:
    code = message = ''
    try:
        err = response.json().get('error', {})
        code, message = err.get('code', ''), err.get('message', '')
    except (ValueError, AttributeError):
        message = response.text[:300]
    return 'Graph {0} {1}: {2}'.format(response.status_code, code, message).strip()


class GraphClient:
    # Marker strings a 403 body carries when the cached token predates a consent change: the
    # app holds the permission but the token was minted without it. A 403 without any marker
    # (e.g. Authorization_RequestDenied "Insufficient privileges") is a real authorization
    # denial - the app role is absent, so refreshing cannot help - and is not retried.
    MISSING_SCOPE_MARKERS = (
        'required scopes are missing',
        'does not contain valid permissions',
        'required roles are missing',
        'missing application roles',
        'requires the following permissions',
    )

    @classmethod
    def _names_missing_scopes(cls, response: requests.Response) -> bool:
        if response.status_code != 403:
            return False
        text = (response.text or '').lower()
        return any(marker in text for marker in cls.MISSING_SCOPE_MARKERS)

    def __init__(self, config: dict, connector_info: dict | None = None):
        self.config = config
        self.connector_info = connector_info
        self.timeout = int(config.get('timeout') or 60)
        self.verify = config.get('verify_ssl', True) is not False

    def _headers(self, force_token: bool = False) -> dict:
        token = auth.get_token(self.config, self.connector_info, force=force_token)
        return {'Authorization': 'Bearer ' + token, 'Accept': 'application/json'}

    def send(self, method: str, path_or_url: str, *, params=None, json_body=None) -> requests.Response:
        url = resolve_url(path_or_url, self.config)
        refreshed = False
        attempt = 0
        while True:
            try:
                response = requests.request(method, url, headers=self._headers(force_token=refreshed),
                                            params=params, json=json_body, timeout=self.timeout,
                                            verify=self.verify)
            except requests.RequestException as error:
                raise ConnectorError('Graph request failed: {0}'.format(error))
            if (response.status_code == 401 or self._names_missing_scopes(response)) and not refreshed:
                refreshed = True
                continue
            if response.status_code in (429, 503) and attempt < MAX_RETRIES:
                attempt += 1
                time.sleep(min(int(response.headers.get('Retry-After', '2') or 2), 30))
                continue
            return response

    def request(self, method: str, path_or_url: str, *, params=None, json_body=None):
        """Send a request; raise ConnectorError on 4xx or 5xx; return parsed JSON, or {} for no content."""
        response = self.send(method, path_or_url, params=params, json_body=json_body)
        if response.status_code >= 400:
            raise ConnectorError(error_text(response))
        if not response.content or response.status_code == 204:
            return {}
        try:
            return response.json()
        except ValueError:
            return response.text

    def collect(self, path: str, params: dict | None = None, limit: int | None = None) -> list:
        """Items of a Graph collection, following @odata.nextLink (same host only), capped at limit."""
        items: list = []
        url, query = path, dict(params or {})
        for _ in range(MAX_PAGES):
            page = self.request('GET', url, params=query or None)
            items.extend(page.get('value', []) if isinstance(page, dict) else [])
            if limit and len(items) >= limit:
                return items[:limit]
            url = page.get('@odata.nextLink') if isinstance(page, dict) else None
            query = None
            if not url:
                break
        return items
