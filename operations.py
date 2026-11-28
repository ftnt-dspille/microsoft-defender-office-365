"""Operations of the Microsoft Defender for Office 365 connector (v2), on Microsoft Graph security alerts_v2.

Each operation validates its parameters with its pydantic input model before any network call, calls
Graph through client.GraphClient, and returns plain dicts shaped like the output models in typed/models.py.
"""

from __future__ import annotations

import json
import re
from urllib.parse import quote

from connectors.core.connector import ConnectorError, get_logger
from pydantic import ValidationError

from . import client as api
from .typed import INPUT_MODELS
from .typed.models import CLASSIFICATION, DETERMINATION, SEVERITY, STATUS

logger = get_logger('microsoft-defender-office-365-v2')

ALERTS = '/security/alerts_v2'


CHOICE_FIELDS = ('alert_id',)
_BRACKET_ID = re.compile(r"\[([^\[\]]+)\]$")


def choice_id(value) -> str:
    """A dropdown stores 'title [alert id]'; a bare alert id is taken as is."""
    text = str(value).strip()
    found = _BRACKET_ID.search(text)
    return found.group(1).strip() if found else text


def _clean(params: dict | None) -> dict:
    """FortiSOAR sends '' for an unset optional field: treat it as not given. Picker values lose their [id]."""
    out = {}
    for key, value in (params or {}).items():
        if value is None or value == '':
            continue
        out[key] = choice_id(value) if key in CHOICE_FIELDS and isinstance(value, str) else value
    return out


def _validated(operation: str, params: dict | None):
    try:
        return INPUT_MODELS[operation].model_validate(_clean(params))
    except ValidationError as error:
        first = error.errors()[0]
        field = '.'.join(str(part) for part in first.get('loc', ())) or 'input'
        raise ConnectorError('Invalid {0} input: {1}: {2}'.format(operation, field, first.get('msg', 'invalid')))


def _odata_str(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def list_alerts(config, params, connector_info=None):
    inp = _validated('list_alerts', params)
    filters = []
    if inp.service_source:
        filters.append('serviceSource eq ' + _odata_str(inp.service_source))
    if inp.status:
        filters.append('status eq ' + _odata_str(STATUS[inp.status]))
    if inp.severity:
        filters.append('severity eq ' + _odata_str(SEVERITY[inp.severity]))
    if inp.classification:
        filters.append('classification eq ' + _odata_str(CLASSIFICATION[inp.classification]))
    if inp.determination:
        filters.append('determination eq ' + _odata_str(DETERMINATION[inp.determination]))
    if inp.created_after:
        filters.append('createdDateTime ge ' + inp.created_after)
    if inp.odata_filter:
        filters.append('(' + inp.odata_filter + ')')
    query = {}
    if filters:
        query['$filter'] = ' and '.join(filters)
    limit = inp.top or 50
    query['$top'] = min(limit, 1000)
    items = api.GraphClient(config, connector_info).collect(ALERTS, query, limit=limit)
    return {'count': len(items), 'items': items}


def get_alert(config, params, connector_info=None):
    inp = _validated('get_alert', params)
    return api.GraphClient(config, connector_info).request('GET', '{0}/{1}'.format(ALERTS, quote(inp.alert_id, safe='')))


def update_alert(config, params, connector_info=None):
    inp = _validated('update_alert', params)
    payload = {}
    if inp.status:
        payload['status'] = STATUS[inp.status]
    if inp.classification:
        payload['classification'] = CLASSIFICATION[inp.classification]
    if inp.determination:
        payload['determination'] = DETERMINATION[inp.determination]
    if inp.assigned_to:
        payload['assignedTo'] = inp.assigned_to
    client = api.GraphClient(config, connector_info)
    path = '{0}/{1}'.format(ALERTS, quote(inp.alert_id, safe=''))
    client.request('PATCH', path, json_body=payload)  # Graph answers 204; read the alert back
    return client.request('GET', path)


def execute_api_request(config, params, connector_info=None):
    inp = _validated('execute_api_request', params)
    query = _parse_json_object(inp.query_params, 'query_params')
    payload = _parse_json_object(inp.payload, 'payload', allow_list=True) if inp.payload else None
    if inp.method == 'GET' and payload is not None:
        raise ConnectorError('A payload is only sent with POST or PATCH')
    response = api.GraphClient(config, connector_info).send(
        inp.method, inp.endpoint, params=query or None, json_body=payload)
    try:
        body = response.json() if response.content else None
    except ValueError:
        body = response.text[:4000]
    return {'status_code': response.status_code, 'ok': response.status_code < 400, 'body': body}


def _parse_json_object(value, field: str, allow_list: bool = False):
    if value in (None, ''):
        return None
    try:
        parsed = json.loads(value) if isinstance(value, str) else value
    except ValueError as error:
        raise ConnectorError('{0} must be JSON: {1}'.format(field, error))
    if not (isinstance(parsed, dict) or (allow_list and isinstance(parsed, list))):
        raise ConnectorError('{0} must be a JSON object'.format(field))
    return parsed


def list_alert_choices(config, params=None, connector_info=None):
    """Dropdown source: recent alerts as 'title [alert id]'."""
    _validated('list_alert_choices', params)
    body = api.GraphClient(config, connector_info).request('GET', ALERTS, params={'$top': 100})
    alerts = body.get('value', []) if isinstance(body, dict) else []
    return ['%s [%s]' % (a.get('title') or a.get('id'), a.get('id')) for a in alerts if a.get('id')]


def health_check(config, params=None, connector_info=None):
    _validated('health_check', params)
    body = api.GraphClient(config, connector_info).request('GET', ALERTS, params={'$top': 1})
    count = len(body.get('value', [])) if isinstance(body, dict) else 0
    return {'status': 'ok', 'count': count}


OPERATIONS = {
    'list_alerts': list_alerts,
    'get_alert': get_alert,
    'update_alert': update_alert,
    'execute_api_request': execute_api_request,
    'health_check': health_check,
    'list_alert_choices': list_alert_choices,
}
