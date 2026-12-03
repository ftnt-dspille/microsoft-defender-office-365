#!/usr/bin/env python3
"""Seed a real Defender for Office 365 alert by submitting a lab message as phishing, then wait for it.

The tenant generates no microsoftDefenderForOffice365 alerts on its own (EICAR and GTUBE
mails are accepted but produce no alert in this trial tenant), so the ingestion proof C1/C3
and the acknowledge/log branches have nothing to work on until an alert exists. The MDO
alert policy "Email reported by user as malware or phish" fires when a message is reported;
this tool files that report programmatically, through the connector's own
execute_api_request, so the seeding exercises the connector while it seeds.

Two modes:
  submit  resolve the newest message in the test user's mailbox and POST an
          emailUrlThreatSubmission (category phishing) to
          POST /security/threatSubmission/emailThreats (beta). The submission id and the
          alert-window start are written to scratch/seed.json under mdo_alert_submission.
  poll    every 120 s call the connector's list_alerts
          (serviceSource=microsoftDefenderForOffice365) for alerts created since the
          submission window and print the first titles that appear. Exits 0 when at least
          one alert is visible, 1 on timeout.

The open question this tool answers empirically: the documented alert policy is about USER
reports (the Outlook Report button); an administrator requestSource submission made
app-only may or may not trigger it. If poll times out with no alert, report the message
once in OWA (Report Phish) and run poll again -- that path is the documented one.

Usage (through make, which loads the lab environment with envrun):
    make seed-alert INSTANCE=<pyfsr-alias> LIVE_ENV=<envrun file> submit
    make seed-alert INSTANCE=<pyfsr-alias> LIVE_ENV=<envrun file> poll

Environment:
    PYFSR_INSTANCE / --instance   box alias (required; no default box)
    M365_TEST_USER_UPN            UPN of the lab test user whose mailbox holds the message to submit
    MDO_ALERT_POLL_MINUTES        poll deadline in minutes (default 45)

Requires the app role ThreatSubmission.ReadWrite.All (grant once with the lab grant script).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

REPO = Path(__file__).resolve().parents[1]
SEED = REPO / "scratch" / "seed.json"
CONN = "microsoft-defender-office-365-v2"
CONFIG = "M365 Lab"
GRAPH = "https://graph.microsoft.com"
SUBMIT_URL = GRAPH + "/beta/security/threatSubmission/emailThreats"


def _env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        sys.exit("%s is required (pass it in the envrun file, never in tracked files)" % name)
    return value


def _graph_token() -> str:
    """An application token from the M365 lab app credentials in the envrun environment."""
    tenant = _env("M365_TENANT_ID")
    r = requests.post(
        "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % tenant,
        data={"grant_type": "client_credentials", "client_id": _env("M365_CLIENT_ID"),
              "client_secret": _env("M365_CLIENT_SECRET"), "scope": GRAPH + "/.default"},
        timeout=60)
    body = r.json()
    if "access_token" not in body:
        sys.exit("token request failed: %s" % json.dumps(body)[:200])
    return body["access_token"]


def _graph_get(url: str, token: str, params: dict | None = None) -> dict:
    r = requests.get(url, headers={"Authorization": "Bearer " + token}, params=params, timeout=60)
    r.raise_for_status()
    return r.json()


def _client():
    import warnings
    warnings.filterwarnings("ignore")
    from pyfsr.instances import InstanceRegistry
    return InstanceRegistry.load().client(_env("PYFSR_INSTANCE"))


def _data(client, op: str, params: dict) -> dict:
    out = client.connectors.execute(CONN, op, params=params)
    status = getattr(out, "status", None)
    if str(status or "Success").lower() != "success":
        raise SystemExit("%s returned %s" % (op, getattr(out, "message", None) or status))
    return getattr(out, "data", out)


def _read_seed() -> dict:
    return json.loads(SEED.read_text()) if SEED.is_file() else {}


def submit() -> None:
    upn = _env("M365_TEST_USER_UPN")
    token = _graph_token()
    uid = _graph_get(GRAPH + "/v1.0/users/" + upn, token, {"$select": "id"})["id"]
    msgs = _graph_get(GRAPH + "/v1.0/users/%s/messages" % uid, token,
                      {"$top": "5", "$orderby": "receivedDateTime desc", "$select": "id,subject,receivedDateTime"})["value"]
    if not msgs:
        sys.exit("the lab mailbox has no messages; send one first (the graph-mail connector's send op)")
    msg = msgs[0]
    print("submitting message %s (%s) subject=%r" % (msg["id"], msg.get("receivedDateTime"), str(msg.get("subject"))[:60]))

    client = _client()
    payload = {"@odata.type": "#microsoft.graph.security.emailUrlThreatSubmission",
               "category": "phishing", "recipientEmailAddress": upn,
               "messageUrl": GRAPH + "/beta/users/%s/messages/%s" % (uid, msg["id"])}
    data = _data(client, "execute_api_request", {"method": "POST", "endpoint": SUBMIT_URL, "payload": payload})
    body = data.get("body") or {}
    if not data.get("ok"):
        raise SystemExit("submission refused: HTTP %s %s" % (data.get("status_code"), str(body)[:300]))
    print("submission %s accepted (status %s, requestSource %s, category %s)" % (
        body.get("id"), body.get("status"), body.get("source"), body.get("category")))

    seed = _read_seed()
    seed["mdo_alert_submission"] = {
        "submission_id": body.get("id"),
        "window_from": (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "submitted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    SEED.parent.mkdir(parents=True, exist_ok=True)
    SEED.write_text(json.dumps(seed, indent=2) + "\n")
    print("seeded %s" % SEED)


def poll() -> None:
    minutes = float(os.environ.get("MDO_ALERT_POLL_MINUTES", "45"))
    seed = _read_seed().get("mdo_alert_submission") or {}
    since = seed.get("window_from") or (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    deadline = time.time() + minutes * 60
    client = _client()
    print("polling list_alerts(serviceSource=microsoftDefenderForOffice365, createdDateTime ge %s) every 120 s for %.0f min" % (since, minutes))
    attempt = 0
    while time.time() < deadline:
        attempt += 1
        data = _data(client, "list_alerts", {"service_source": "microsoftDefenderForOffice365",
                                             "created_after": since, "top": 25})
        items = data.get("items") or []
        if data.get("count"):
            print("[%s] %d MDO alert(s) visible:" % (datetime.now(timezone.utc).strftime("%H:%M:%S"), data["count"]))
            for a in items[:6]:
                print("   %s | severity=%s created=%s" % (a.get("title") or a.get("displayName"),
                                                          a.get("severity"), a.get("createdDateTime")))
            return 0
        print("[%s] poll %d: none yet" % (datetime.now(timezone.utc).strftime("%H:%M:%S"), attempt))
        time.sleep(120)
    print("no MDO alert appeared before the deadline; if the submission stays unalerted, report the "
          "message once in OWA (Report Phish) and run poll again")
    return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("mode", choices=("submit", "poll"))
    ap.add_argument("--instance", default=os.environ.get("PYFSR_INSTANCE", ""))
    args = ap.parse_args(argv)
    if not args.instance:
        ap.error("needs --instance or PYFSR_INSTANCE (no default box)")
    os.environ.setdefault("PYFSR_INSTANCE", args.instance)
    return submit() if args.mode == "submit" else poll()


if __name__ == "__main__":
    sys.exit(main() or 0)
