"""Copyright start
  Copyright (C) 2008 - 2022 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end"""
import copy
# -----------------------------------------
# Microsoft Defender for Office 365
# -----------------------------------------
import json
from requests import request, exceptions as req_exceptions
from connectors.core.connector import get_logger, ConnectorError
from .microsoft_api_auth import *
from .constant import *
from urllib import parse

logger = get_logger('microsoft-defender-office-365')


def convert_date_time(ts):
    try:
        ts = datetime.strptime(ts, '%Y-%m-%dT%H:%M:%S.%fZ').strftime('%Y-%m-%dT%H:%M:%SZ')
        return ts
    except Exception as err:
        logger.error("Convert Date {0}".format(str(err)))
        raise ConnectorError(str(err))


def api_request(method, endpoint, connector_info, config, params=None, data=None, headers={}):
    try:
        ms = MicrosoftAuth(config)
        token = ms.validate_token(config, connector_info)

        endpoint = ms.host + "/" + API_VERSION + endpoint

        headers['Authorization'] = token
        headers['Content-Type'] = 'application/json'
        try:
            logger.debug("Requested URL: [{0}] Query Params:[{1}] Query Data: [{2}]".format(endpoint, params, data))
            response = request(method, endpoint, headers=headers, params=params,
                               data=json.dumps(data), verify=ms.verify_ssl)
            logger.debug("Response code: [{0}] Response URL: [{1}]".format(response.status_code, response.url))
            if response.status_code in [200, 201, 204]:
                if response.text != "":
                    return response.json()
                else:
                    return True
            elif response.status_code == 206:
                return {"response_code": response.status_code,
                        "description": response.reason,
                        "result": response.json()}
            else:
                if response.text != "":
                    err_resp = response.json()
                    logger.debug("Error Response: {0}".format(err_resp))
                    failure_msg = err_resp['error']['message']
                    error_msg = 'Response [{0}:{1} Details: {2}]'.format(response.status_code, response.reason,
                                                                         failure_msg if failure_msg else '')
                else:
                    error_msg = 'Response [{0}:{1}]'.format(response.status_code, response.reason)
                logger.error(error_msg)
                raise ConnectorError(error_msg)
        except req_exceptions.SSLError:
            logger.error('An SSL error occurred')
            raise ConnectorError('An SSL error occurred')
        except req_exceptions.ConnectionError:
            logger.error('A connection error occurred')
            raise ConnectorError('A connection error occurred')
        except req_exceptions.Timeout:
            logger.error('The request timed out')
            raise ConnectorError('The request timed out')
        except req_exceptions.RequestException:
            logger.error('There was an error while handling the request')
            raise ConnectorError('There was an error while handling the request')
        except Exception as err:
            raise ConnectorError(str(err))
    except Exception as err:
        raise ConnectorError(str(err))


def list_alerts(config, params, connector_info):
    filter_str = []
    created_date_time = params.get('start_date')
    if created_date_time:
        created_date_time = (params.get('start_date'))
    filter_params = {
        'createdDateTime': created_date_time,
        'status': status_mapping_dict.get(params.get('status')) if params.get(
            'status') else '',
        'severity': severity_mapping_dict.get(params.get('severity')) if params.get(
            'severity') else '',
        'classification': classification_mapping_dict.get(params.get('classification')) if params.get(
            'classification') else '',
        'determination': determination_mapping_dict.get(params.get('determination')) if params.get(
            'determination') else ''
    }
    filter_params = {k: v for k, v in filter_params.items() if v is not None and v != ''}

    for item, value in filter_params.items():
        if item == 'createdDateTime':
            filter_str.append(item + ' ge ' + value)
        else:
            filter_str.append(item + ' eq ' + f"'{value}'")

    filter_query = params.get("query")
    if filter_query:
        filter_str.append("{0}".format(filter_query))

    filter_str = ' and '.join(filter_str)
    logger.debug("Checking the Query String:{0}".format(filter_str))
    payload = {
        '$filter': filter_str,
        '$skip': params.get('$skip'),
        '$top': params.get('$top')
    }
    payload = {k: v for k, v in payload.items() if v is not None and v != ''}
    logger.debug("Checking the Payload:{0}".format(payload))
    response = api_request("GET", URL, connector_info, config, params=payload)
    return response


def get_alert(config, params, connector_info):
    try:
        response = api_request("GET", "{0}{1}".format(URL, params.get('id')), connector_info, config)
        return response
    except Exception as err:
        raise ConnectorError(str(err))


def update_alert(config, params, connector_info):
    try:
        payload = {
            'status': status_mapping_dict.get(params.get('status')) if params.get(
                'status') else '',
            'assignedTo': params.get('assignedTo'),
            'classification': classification_mapping_dict.get(params.get('classification')) if params.get(
                'classification') else '',
            'determination': determination_mapping_dict.get(params.get('determination')) if params.get(
                'determination') else ''
        }
        payload = {k: v for k, v in payload.items() if v is not None and v != ''}
        logger.debug("Checking the Payload:{0}".format(payload))

        response = api_request("PATCH", "{0}{1}".format(URL, params.get('id')), connector_info, config, data=payload)
        return response

    except Exception as err:
        raise ConnectorError(str(err))


def _check_health(config, connector_info):
    if check(config, connector_info) and list_alerts(config, params={}, connector_info=connector_info):
        return True


operations = {
    "list_alerts": list_alerts,
    "get_alert": get_alert,
    "update_alert": update_alert
}
