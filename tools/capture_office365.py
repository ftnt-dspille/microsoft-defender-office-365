#!/usr/bin/env python3
"""Capture live responses of the Defender for Office 365 connector from a FortiSOAR box.

Runs each operation through the box's installed connector (pyfsr client.connectors.execute), so the captures are
exactly what a playbook receives. Writes sanitised JSON to fixtures/live/<op>.json and error mocks to
fixtures/live/errors/<op>.<status>.json. Nothing is written with real tenant strings.

Usage:
  capture_office365.py capture                 # every operation: success mocks and error mocks
  capture_office365.py sanitize-check ENVFILE  # fail if real tenant, account or address strings are in tracked files

Environment (never printed):
  PYFSR_INSTANCE  the box alias (required; no default)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures" / "live"
ERRORS = FIXTURES / "errors"
CONNECTOR = "microsoft-defender-office-365-v2"
VERSION = "2.0.0"
CONFIG_NAME = "M365 Lab"
PROBE_CONFIG = "M365 Lab 401 probe"
SOURCE_CONNECTOR = "microsoft-365-defender-v2"
SOURCE_CONFIG = "M365 Lab"
MISSING_ALERT = "00000000-0000-4000-8000-00000000000a_1"
OPS = ["health_check", "list_alerts", "get_alert", "update_alert", "execute_api_request", "list_alert_choices"]
SYNTHETIC_403 = "Graph 403 Authorization_RequestDenied: Insufficient privileges to complete the operation."
SYNTHETIC_429 = "Graph 429 TooManyRequests: Rate limit is exceeded. Try again in 0 seconds."


def client():
    from pyfsr.instances import InstanceRegistry
    alias = os.environ.get("PYFSR_INSTANCE")
    if not alias:
        sys.exit("set PYFSR_INSTANCE to the box alias")
    c = InstanceRegistry.load().client(alias)
    c.timeout = 240
    return c


def _sha_hex(seed: str, length: int) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()[:length]


def sanitize(obj):
    """Replace GUIDs, addresses and account names with placeholders (deterministic, so fixtures stay consistent)."""
    text = json.dumps(obj, indent=2, default=str)
    text = re.sub(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
                  lambda m: "00000000-0000-4000-8000-" + _sha_hex(m.group(0), 12), text)
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", lambda m: "198.51.100." + str(int(_sha_hex(m.group(0), 2), 16) % 250 + 1), text)
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}", "user@example.test", text)
    text = re.sub(r"(?i)\b(?!contoso\.)[a-z0-9-]+\.onmicrosoft\.com", "contoso.example.test", text)
    text = re.sub(r"(?i)(bearer |access_token\"?\s*:\s*\")[^\"\s]+", r"\1<redacted>", text)
    return json.loads(text)


def _execute(c, op, params, config=CONFIG_NAME):
    try:
        res = c.connectors.execute(CONNECTOR, op, version=VERSION, config=config, params=params)
        return {"ok": True, "data": getattr(res, "data", res)}
    except Exception as error:
        return {"ok": False, "error": str(error)}


def _source_identity(c) -> dict:
    src = [cc for cc in c.connectors.list_configurations(connector=SOURCE_CONNECTOR) if cc.name == SOURCE_CONFIG]
    if not src:
        sys.exit("source configuration not found on the box")
    cfg = src[0].model_dump()["config"]
    return {"tenant_id": cfg["tenant_id"], "client_id": cfg["client_id"], "client_secret": cfg["client_secret"]}


def cmd_config() -> None:
    c = client()
    cfg = _source_identity(c)
    body = {"tenant_id": cfg["tenant_id"], "client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
            "verify_ssl": True, "timeout": 60}
    c.connectors.upsert_configuration(CONNECTOR, body, name=CONFIG_NAME, version=VERSION, default=True)
    print("configuration saved:", CONFIG_NAME)


def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n")


def _error_mock(op: str, status: int, text: str, source: str, note: str = "") -> None:
    mock = {"operation": op, "status": status, "source": source, "error": text}
    if note:
        mock["note"] = note
    _write(ERRORS / ("%s.%d.json" % (op, status)), sanitize(mock))


def _delete_probe(c) -> None:
    for cc in c.connectors.list_configurations(connector=CONNECTOR):
        if cc.name == PROBE_CONFIG:
            try:
                c.connectors.delete_configuration(cc.config_id)
            except Exception as error:
                print("could not delete the probe configuration:", str(error)[:120])


def cmd_capture() -> None:
    c = client()
    FIXTURES.mkdir(parents=True, exist_ok=True)
    ok, problems = set(), {}

    def success(op, params):
        out = _execute(c, op, params)
        if out["ok"]:
            ok.add(op)
            _write(FIXTURES / (op + ".json"), sanitize(out["data"]))
            print("ok   ", op)
        else:
            problems[op] = out["error"]
            print("ERR  ", op, out["error"][:160])
        return out

    success("health_check", {})
    success("list_alert_choices", {})
    listed = success("list_alerts", {"top": 3})
    alert_id = listed["data"]["items"][0]["id"] if listed["ok"] and listed["data"]["items"] else ""
    if not alert_id:
        sys.exit("no alert in the tenant to capture against")
    success("get_alert", {"alert_id": alert_id})
    original = _execute(c, "get_alert", {"alert_id": alert_id})["data"]
    updated = success("update_alert", {"alert_id": alert_id, "status": "In Progress"})
    label = {"new": "New", "inProgress": "In Progress", "resolved": "Resolved"}.get(original.get("status"), "New")
    restore = _execute(c, "update_alert", {"alert_id": original["id"], "status": label})
    after = _execute(c, "get_alert", {"alert_id": alert_id})
    if not restore["ok"] or not after["ok"] or after["data"].get("status") != original.get("status"):
        print("WARN the alert status was not restored:", restore.get("error", "")[:120],
              "now", after.get("data", {}).get("status"), "expected", original.get("status"))
    success("execute_api_request", {"method": "GET", "endpoint": "/security/alerts_v2",
                                    "query_params": json.dumps({"$top": 1})})
    del updated

    # 404 live: an unknown alert through the reads and the update, and through the pass-through (as data).
    for op, params in [("get_alert", {"alert_id": MISSING_ALERT}),
                       ("update_alert", {"alert_id": MISSING_ALERT, "status": "In Progress"})]:
        out = _execute(c, op, params)
        if not out["ok"]:
            _error_mock(op, 404, out["error"], "live")
        else:
            print("NO 404 for", op)
    out = _execute(c, "execute_api_request", {"method": "GET", "endpoint": "/security/alerts_v2/" + MISSING_ALERT})
    if out["ok"] and out["data"]["status_code"] == 404:
        body = out["data"]["body"]["error"]
        _error_mock("execute_api_request", 404, "Graph 404 %s: %s" % (body["code"], body["message"]), "live",
                    "pass-through returns the status as data; text rebuilt from the returned body")
    else:
        print("NO 404 for execute_api_request")

    # 403 live: the mailbox usage report needs a role the app does not hold.
    out = _execute(c, "execute_api_request", {"method": "GET", "endpoint": "/reports/getMailboxUsageDetail(period='D7')"})
    if out["ok"] and out["data"]["status_code"] == 403:
        body = out["data"]["body"]["error"]
        _error_mock("execute_api_request", 403, "Graph 403 %s: %s" % (body["code"], body["message"]), "live",
                    "pass-through returns the status as data")
    else:
        print("NO live 403 for execute_api_request")
    for op in OPS:
        if op != "execute_api_request":
            _error_mock(op, 403, SYNTHETIC_403, "synthetic",
                        "the app holds the alert role; a 403 on this read cannot be forced in the lab")

    # 401 live: the same ops with a wrong client secret in a probe configuration (Entra rejects it).
    identity = _source_identity(c)
    body = {"tenant_id": identity["tenant_id"], "client_id": identity["client_id"],
            "client_secret": "invalid-secret-for-401-capture", "verify_ssl": True, "timeout": 60}
    c.connectors.upsert_configuration(CONNECTOR, body, name=PROBE_CONFIG, version=VERSION, default=False)
    valid = {"get_alert": {"alert_id": alert_id}, "update_alert": {"alert_id": alert_id, "status": "In Progress"},
             "execute_api_request": {"method": "GET", "endpoint": "/security/alerts_v2"}}
    try:
        for op in OPS:
            out = _execute(c, op, valid.get(op, {}), config=PROBE_CONFIG)
            if out["ok"]:
                print("NO 401 for", op)
                continue
            _error_mock(op, 401, out["error"], "live", "from the token endpoint with a wrong client secret")
    finally:
        _delete_probe(c)

    for op in OPS:
        _error_mock(op, 429, SYNTHETIC_429, "synthetic", "throttling cannot be forced on the lab tenant")
        if not (ERRORS / ("%s.404.json" % op)).exists():
            _error_mock(op, 404, "Graph 404 ResourceNotFound: Resource was not found", "synthetic",
                        "the read returns an empty collection for no match; the not-found text is Graph's own")
    print("success mocks:", sorted(ok), "| problems:", sorted(problems))


FORBIDDEN = [r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", r"\b172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+\b",
             r"\b192\.168\.\d+\.\d+\b", r"[A-Za-z0-9._%+-]+@(?!example\.test)[A-Za-z0-9.-]+\.[a-z]{2,}"]
GUID = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")


def cmd_sanitize_check(env_path: str) -> None:
    env = {}
    for line in Path(env_path).read_text().splitlines():
        if line.strip() and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    real = [env[k] for k in ("M365_TENANT_ID", "M365_CLIENT_ID", "M365_CLIENT_SECRET", "M365_TEST_USER_UPN") if env.get(k)]
    hits = []
    files = list(FIXTURES.rglob("*.json")) + [p for p in ROOT.rglob("*.py") if ".venv" not in p.parts and "reference" not in p.parts] \
        + [ROOT / "info.json", ROOT / "README.md", ROOT / "release_notes.md", ROOT / "playbooks" / "playbooks.yaml"]
    for path in files:
        if not path.exists():
            continue
        text = path.read_text(errors="ignore")
        for value in real:
            if value and value.lower() in text.lower():
                hits.append("%s: real value" % path.relative_to(ROOT))
        for pattern in FORBIDDEN:
            for match in re.finditer(pattern, text):
                if "example" in match.group(0) or match.group(0).startswith("198.51.100."):
                    continue
                hits.append("%s: %s" % (path.relative_to(ROOT), match.group(0)[:40]))
                break
        for match in GUID.finditer(text):
            if not match.group(0).startswith("00000000-"):
                hits.append("%s: guid %s" % (path.relative_to(ROOT), match.group(0)[:12]))
                break
    if hits:
        print("\n".join(sorted(set(hits))[:40]))
        sys.exit(1)
    print("sanitize-check clean")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "config":
        cmd_config()
    elif cmd == "capture":
        cmd_capture()
    elif cmd == "sanitize-check":
        cmd_sanitize_check(sys.argv[2])
    else:
        print(__doc__)
        sys.exit(2)
