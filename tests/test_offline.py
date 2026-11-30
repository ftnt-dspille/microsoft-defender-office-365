"""Offline behaviour of every operation over real HTTP against the loopback fake (tests/fake_graph.py)."""
import pytest

import fake_graph
from conftest import ConnectorError, saved_configs
from dfo_v2 import auth


def test_list_alerts_follows_nextlink_up_to_the_limit(fake, config, ops, connector_info):
    out = ops.list_alerts(config, {"top": 3}, connector_info)
    assert out["count"] == 3
    assert [a["status"] for a in out["items"]] == ["resolved", "new", "resolved"]
    assert sum(1 for r in fake.requests if r[1] == "/v1.0/security/alerts_v2") == 2  # two pages


def test_list_alerts_filters_are_composed_as_odata(fake, config, ops, connector_info):
    ops.list_alerts(config, {"service_source": "microsoftDefenderForEndpoint", "status": "In Progress",
                             "severity": "High", "classification": "True Positive",
                             "determination": "Phishing", "created_after": "2026-11-01T02:00:00+02:00",
                             "odata_filter": "title ne 'x'", "top": 5}, connector_info)
    flt = fake.requests[-1][2]["$filter"][0]
    assert "serviceSource eq 'microsoftDefenderForEndpoint'" in flt
    assert "status eq 'inProgress'" in flt and "severity eq 'high'" in flt
    assert "classification eq 'truePositive'" in flt and "determination eq 'phishing'" in flt
    assert "createdDateTime ge 2026-11-01T00:00:00Z" in flt and "(title ne 'x')" in flt


def test_office_service_filter_returns_no_alerts_on_this_tenant(fake, config, ops, connector_info):
    out = ops.list_alerts(config, {"service_source": "microsoftDefenderForOffice365"}, connector_info)
    assert out == {"count": 0, "items": []}


def test_invalid_input_is_refused_before_any_request(fake, config, ops, connector_info):
    with pytest.raises(ConnectorError, match="Invalid list_alerts input: status"):
        ops.list_alerts(config, {"status": "Open"}, connector_info)
    with pytest.raises(ConnectorError, match="Invalid get_alert input: alert_id"):
        ops.get_alert(config, {"alert_id": "../users"}, connector_info)
    with pytest.raises(ConnectorError, match="give at least one"):
        ops.update_alert(config, {"alert_id": fake_graph.ALERT_ID}, connector_info)
    with pytest.raises(ConnectorError, match="Invalid list_alerts input"):
        ops.list_alerts(config, {"top": 5000}, connector_info)
    with pytest.raises(ConnectorError, match="Invalid list_alerts input"):
        ops.list_alerts(config, {"unknown": 1}, connector_info)
    assert fake.requests == []


def test_get_alert_and_not_found(fake, config, ops, connector_info):
    assert ops.get_alert(config, {"alert_id": fake_graph.ALERT_ID}, connector_info)["title"].startswith("'EICAR")
    with pytest.raises(ConnectorError, match="Graph 404 ResourceNotFound"):
        ops.get_alert(config, {"alert_id": "missing-alert_1"}, connector_info)


def test_update_alert_sends_graph_values_and_returns_the_alert(fake, config, ops, connector_info):
    out = ops.update_alert(config, {"alert_id": fake_graph.ALERT_ID, "status": "In Progress",
                                    "classification": "False Positive", "determination": "Unwanted Software",
                                    "assigned_to": "analyst@example.test"}, connector_info)
    assert fake.patches == [(fake_graph.ALERT_ID, {"status": "inProgress", "classification": "falsePositive",
                                                   "determination": "unwantedSoftware",
                                                   "assignedTo": "analyst@example.test"})]
    assert out["status"] == "inProgress" and out["assignedTo"] == "analyst@example.test"


def test_execute_api_request_returns_errors_as_data(fake, config, ops, connector_info):
    out = ops.execute_api_request(config, {"method": "GET", "endpoint": "/reports/getMailboxUsageDetail(period='D7')"},
                                  connector_info)
    assert out["status_code"] == 403 and out["ok"] is False and out["body"]["error"]["code"] == "S2SUnauthorized"


def test_execute_api_request_get_and_refuses_other_hosts(fake, config, ops, connector_info):
    out = ops.execute_api_request(config, {"method": "GET", "endpoint": "/security/alerts_v2",
                                           "query_params": '{"$top": 1}'}, connector_info)
    assert out["status_code"] == 200 and len(out["body"]["value"]) == 1
    with pytest.raises(ConnectorError, match="Refusing to call a host other than Microsoft Graph"):
        ops.execute_api_request(config, {"method": "GET", "endpoint": "https://evil.example.com/v1.0/x"},
                                connector_info)
    assert all("evil" not in r[1] for r in fake.requests)


def test_execute_api_request_payload_needs_post_or_patch(fake, config, ops, connector_info):
    with pytest.raises(ConnectorError, match="payload is only sent"):
        ops.execute_api_request(config, {"method": "GET", "endpoint": "/security/alerts_v2", "payload": '{"a": 1}'},
                                connector_info)


def test_expired_cached_token_is_refreshed_once_on_401(fake, config, ops, connector_info):
    config.update({"access_token": "tok-old", "token_scope": auth.GRAPH_SCOPE, "expires_on": 9e12})
    assert ops.get_alert(config, {"alert_id": fake_graph.ALERT_ID}, connector_info)["id"] == fake_graph.ALERT_ID
    assert fake.tokens_issued == 1 and config["access_token"] == "tok-1"
    assert saved_configs, "the refreshed token is written back to the configuration"


def test_throttled_requests_are_retried(fake, config, ops, connector_info):
    fake.throttle_next = 2
    assert ops.get_alert(config, {"alert_id": fake_graph.ALERT_ID}, connector_info)["id"] == fake_graph.ALERT_ID
    assert sum(1 for r in fake.requests if r[1].endswith(fake_graph.ALERT_ID)) == 3


def test_forbidden_is_a_connector_error_with_the_status(fake, config, ops, connector_info):
    fake.fail_next_api = [(403, {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}})]
    with pytest.raises(ConnectorError, match="Graph 403 Authorization_RequestDenied: Insufficient privileges"):
        ops.list_alerts(config, {}, connector_info)


def test_missing_scope_403_refreshes_the_token_once_and_retries(fake, config, ops, connector_info):
    # A token minted before a consent change: the app holds the permission but the cached
    # token lacks it, and Graph names the missing permission in the 403 body.
    config.update({"access_token": "tok-old", "token_scope": auth.GRAPH_SCOPE, "expires_on": 9e12})
    fake.valid_tokens.add("tok-old")  # the cached token itself is accepted; only its scope is stale
    fake.fail_next_api = [(403, {"error": {
        "code": "InvalidPermissions",
        "message": "Provided authorization token does not contain valid permissions for the API"}})]
    assert ops.list_alerts(config, {}, connector_info)
    assert fake.tokens_issued == 1 and config["access_token"] != "tok-old"
    assert saved_configs, "the refreshed token is written back to the configuration"


def test_plain_403_is_not_retried_with_a_refresh(fake, config, ops, connector_info):
    # Authorization_RequestDenied without the permission marker is a real denial: the app
    # role is absent, so refreshing the token cannot help.
    config.update({"access_token": "tok-old", "token_scope": auth.GRAPH_SCOPE, "expires_on": 9e12})
    fake.valid_tokens.add("tok-old")
    fake.fail_next_api = [(403, {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}})]
    with pytest.raises(ConnectorError, match="Graph 403 Authorization_RequestDenied"):
        ops.list_alerts(config, {}, connector_info)
    assert fake.tokens_issued == 0 and config["access_token"] == "tok-old"


def test_bad_client_secret_is_reported_clearly(fake, config, ops, connector_info):
    config["client_secret"] = "wrong"
    with pytest.raises(ConnectorError, match="Entra ID rejected the client credentials"):
        ops.list_alerts(config, {}, connector_info)


def test_health_check_and_dispatch(fake, config, ops, connector_info):
    assert ops.health_check(config, {}, connector_info) == {"status": "ok", "count": 1}
    from dfo_v2.connector import MicrosoftDefenderOffice365 as C
    c = C()
    assert c.execute(config, "list_alerts", {}, connector_info=connector_info)["count"] == 3
    with pytest.raises(ConnectorError, match="Unknown operation"):
        c.execute(config, "nope", {})


def test_alert_dropdown_source_returns_title_and_id_strings(fake, config, ops, connector_info):
    choices = ops.list_alert_choices(config, {}, connector_info)
    assert choices[0] == "'EICAR_Test_File' malware was prevented [%s]" % fake_graph.ALERT_ID
    assert len(choices) == 2  # one page, as the fake serves it


def test_picked_alert_value_with_bracketed_id_reaches_get_alert(fake, config, ops, connector_info):
    picked = "Suspicious sign-in [%s]" % fake_graph.ALERT_ID
    out = ops.get_alert(config, {"alert_id": picked}, connector_info)
    assert out["id"] == fake_graph.ALERT_ID
    assert ops.choice_id(fake_graph.ALERT_ID) == fake_graph.ALERT_ID
