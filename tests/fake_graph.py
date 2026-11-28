"""Loopback fake of Microsoft Graph security alerts_v2 and the Entra ID token endpoint.

Real HTTP on 127.0.0.1, so every request in the offline tests goes through requests, the token cache, retry
and error mapping. Shapes follow live responses from the lab tenant (fixtures/live). STATE records every API
call and holds the knobs the tests use to force 401, 429 and error paths.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

TENANT = "00000000-0000-0000-0000-000000000000"
GOOD_SECRET = "good-secret-for-tests"
ALERT_ID = "da7a77bec7-4bd5-474d-8f8d-62d38cf47edb_1"

ALERTS = [
    {"id": ALERT_ID, "providerAlertId": "7a77bec7-4bd5-474d-8f8d-62d38cf47edb_1", "incidentId": "1",
     "status": "resolved", "severity": "informational", "classification": None, "determination": None,
     "serviceSource": "microsoftDefenderForEndpoint", "detectionSource": "antivirus",
     "productName": "Microsoft Defender for Endpoint", "title": "'EICAR_Test_File' malware was prevented",
     "description": "Malware and unwanted software are undesirable applications.", "category": "Malware",
     "assignedTo": None, "createdDateTime": "2026-11-25T22:20:00Z", "lastUpdateDateTime": "2026-11-25T22:31:00Z",
     "mitreTechniques": [], "evidence": []},
    {"id": "b1c2d3e4f5-0000-4000-8000-000000000002_1", "status": "new", "severity": "medium",
     "classification": None, "determination": None, "serviceSource": "microsoftDefenderForIdentity",
     "title": "Suspicious sign-in", "createdDateTime": "2026-11-26T10:00:00Z", "assignedTo": None,
     "mitreTechniques": ["T1110"], "evidence": []},
    {"id": "c2d3e4f5a6-0000-4000-8000-000000000003_1", "status": "resolved", "severity": "low",
     "classification": "falsePositive", "determination": "notMalicious",
     "serviceSource": "microsoftDefenderForEndpoint", "title": "Unwanted software",
     "createdDateTime": "2026-11-27T09:00:00Z", "assignedTo": "analyst@example.test", "mitreTechniques": [],
     "evidence": []},
]


BASE = {"url": "https://graph.microsoft.com"}  # set to the loopback base by start(); nextLink points there


class State:
    def __init__(self):
        self.reset()

    def reset(self):
        self.requests = []            # (method, path, query, body) of every API call
        self.patches = []             # (alert id, body) of every PATCH
        self.tokens_issued = 0
        self.valid_tokens = set()
        self.fail_next_api = []       # (status, body) returned once, before normal handling
        self.throttle_next = 0        # 429 answers before normal handling
        self.page_size = 2            # alerts per page; the rest come on @odata.nextLink
        self.alerts = [dict(a) for a in ALERTS]


STATE = State()


def _err(status, code, message):
    return status, {"error": {"code": code, "message": message, "innerError": {}}}


def _route(method, path, query, body):
    if method == "GET" and path == "/v1.0/security/alerts_v2":
        flt = query.get("$filter", [""])[0]
        items = [a for a in STATE.alerts if "serviceSource eq 'microsoftDefenderForOffice365'" not in flt]
        if "status eq 'inProgress'" in flt:
            items = [a for a in items if a.get("status") == "inProgress"]
        skip = int(query.get("$skiptoken", ["0"])[0])
        top = int(query.get("$top", [str(STATE.page_size)])[0])
        size = min(top, STATE.page_size)
        page = items[skip:skip + size]
        out = {"@odata.context": "x", "value": page}
        if skip + size < len(items):
            out["@odata.nextLink"] = "%s/v1.0/security/alerts_v2?$skiptoken=%d&$top=%d" % (
                BASE["url"], skip + size, top)
        return 200, out
    m = re.fullmatch(r"/v1\.0/security/alerts_v2/([^/]+)", path)
    if m and method == "GET":
        for alert in STATE.alerts:
            if alert["id"] == m.group(1):
                return 200, alert
        return _err(404, "ResourceNotFound", "Alert %s was not found" % m.group(1))
    if m and method == "PATCH":
        for alert in STATE.alerts:
            if alert["id"] == m.group(1):
                STATE.patches.append((alert["id"], body))
                alert.update({k: v for k, v in (body or {}).items()})
                return 204, None
        return _err(404, "ResourceNotFound", "Alert %s was not found" % m.group(1))
    if method == "GET" and path == "/v1.0/reports/getMailboxUsageDetail(period='D7')":
        return _err(403, "S2SUnauthorized", "Authorization is required for this report.")
    return _err(404, "ResourceNotFound", "No route for " + path)


def make_handler():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, body, headers=None):
            raw = json.dumps(body).encode() if body is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _body(self):
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length).decode() if length else ""

        def do_POST(self):
            parsed = urlparse(self.path)
            if parsed.path.endswith("/oauth2/v2.0/token"):
                form = parse_qs(self._body())
                if form.get("client_secret", [""])[0] != GOOD_SECRET:
                    return self._send(401, {"error": "invalid_client", "error_description": "AADSTS7000215: bad secret"})
                STATE.tokens_issued += 1
                token = "tok-%d" % STATE.tokens_issued
                STATE.valid_tokens.add(token)
                return self._send(200, {"access_token": token, "expires_in": 3599, "token_type": "Bearer"})
            return self._api("POST", parsed)

        def do_GET(self):
            return self._api("GET", urlparse(self.path))

        def do_PATCH(self):
            return self._api("PATCH", urlparse(self.path))

        def _api(self, method, parsed):
            query = parse_qs(parsed.query)
            raw = self._body() if method in ("POST", "PATCH") else ""
            body = json.loads(raw) if raw else None
            STATE.requests.append((method, parsed.path, query, body))
            token = self.headers.get("Authorization", "").replace("Bearer ", "", 1)
            if token not in STATE.valid_tokens:
                return self._send(401, {"error": {"code": "InvalidAuthenticationToken", "message": "Access token has expired or is not yet valid."}})
            if STATE.throttle_next > 0:
                STATE.throttle_next -= 1
                return self._send(429, {"error": {"code": "TooManyRequests", "message": "Rate limit"}}, {"Retry-After": "0"})
            if STATE.fail_next_api:
                status, body_out = STATE.fail_next_api.pop(0)
                return self._send(status, body_out)
            status, body_out = _route(method, parsed.path, query, body)
            return self._send(status, body_out)

    return Handler


def start():
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    BASE["url"] = "http://127.0.0.1:%d" % server.server_address[1]
    return server, BASE["url"]
