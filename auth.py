"""Application-only authentication for the Microsoft Defender for Office 365 connector.

Client credentials against Entra ID for Microsoft Graph (scope https://graph.microsoft.com/.default).
The app registration needs SecurityAlert.Read.All (or SecurityAlert.ReadWrite.All to update alerts),
with admin consent. The access token is cached in the connector configuration between runs (the way the
Fortinet Microsoft connectors do it, connectors.core.utils.update_connnector_config; note the triple n).
The cache is keyed by scope.
"""

from __future__ import annotations

import time

import requests
from connectors.core.connector import ConnectorError, get_logger

try:
    from connectors.core.utils import update_connnector_config
except ImportError:  # offline tests and local tooling
    def update_connnector_config(*args, **kwargs):
        raise ConnectorError('update_connnector_config is unavailable outside FortiSOAR')

logger = get_logger('microsoft-defender-office-365-v2')

LOGIN_HOST = 'https://login.microsoftonline.com'
GRAPH_BASE = 'https://graph.microsoft.com/v1.0'
GRAPH_SCOPE = 'https://graph.microsoft.com/.default'
TOKEN_SKEW_SECONDS = 120


def persist(config: dict, connector_info: dict | None, updates: dict) -> None:
    config.update(updates)
    if not connector_info:
        return
    name = connector_info.get('connector_name')
    version = connector_info.get('connector_version')
    config_id = connector_info.get('config_id') or config.get('config_id')
    if not (name and version and config_id):
        return
    try:
        update_connnector_config(name, version, config, config_id)
    except Exception as error:  # a failed cache write must never fail an operation
        logger.error('Could not persist token cache: {0}'.format(error))


def _tenant(config: dict) -> str:
    tenant = str(config.get('tenant_id') or '').strip()
    if not tenant:
        raise ConnectorError('Tenant ID is required')
    return tenant


def get_token(config: dict, connector_info: dict | None = None, *, force: bool = False) -> str:
    """A valid Graph access token, refreshed through client credentials when needed."""
    scope = GRAPH_SCOPE
    cached = config.get('access_token')
    expires_on = float(config.get('expires_on') or 0)
    if cached and not force and config.get('token_scope') == scope and expires_on - TOKEN_SKEW_SECONDS > time.time():
        return cached
    client_id = str(config.get('client_id') or '').strip()
    secret = config.get('client_secret') or ''
    if not client_id or not secret:
        raise ConnectorError('Client ID and Client Secret are required')
    tenant = _tenant(config)
    try:
        response = requests.post(
            '{0}/{1}/oauth2/v2.0/token'.format(LOGIN_HOST, tenant),
            data={'grant_type': 'client_credentials', 'client_id': client_id,
                  'client_secret': secret, 'scope': scope},
            timeout=int(config.get('timeout') or 60))
    except requests.RequestException as error:
        raise ConnectorError('Entra ID token request failed: {0}'.format(error))
    body = response.json() if response.content else {}
    if response.status_code != 200 or 'access_token' not in body:
        detail = body.get('error_description') or body.get('error') or response.text[:200]
        raise ConnectorError('Entra ID rejected the client credentials ({0}): {1}'.format(
            response.status_code, str(detail).split('\r\n')[0][:300]))
    persist(config, connector_info, {
        'access_token': body['access_token'],
        'token_scope': scope,
        'expires_on': time.time() + int(body.get('expires_in', 3599))})
    return config['access_token']
