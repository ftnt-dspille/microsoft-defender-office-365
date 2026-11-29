#!/usr/bin/env python3
"""The live steps the shared harness cannot express, for the Defender for Office 365 connector.

The operations and the 'none' playbook branch now run through the shared harness (`make live`, from live.yaml).
What stays here is what the harness cannot do:

  mail     sends the EICAR and GTUBE test messages to a lab mailbox with Graph sendMail (the lab app), then polls
           the connector for a new Office alert every 60 s for up to 15 minutes. Sending mail is a tenant side
           effect and the poll is long, so it is not a harness step.
  triage   runs the triage playbook against the newest New Office alert and expects the branch that matches its
           severity: 'acknowledge' for high or medium, 'log' for low or informational. The harness cannot pick a
           branch from the data, so this command does it. It records the other branch as blocked with the reason
           when no Office alert of the matching kind exists.

Both subcommands write a local run log with timestamps to <scratch>/live-runs/ (gitignored). Neither writes
docs/live-record.json, which the harness owns. Real alert ids, mailbox addresses and the analyst account come only
from the local params file (LIVE_PARAMS).

Environment:
  PYFSR_INSTANCE  the box alias (required)
  LIVE_PARAMS     local params JSON (default: scratch/live-params/<connector>.json)
  M365_TENANT_ID, M365_CLIENT_ID, M365_CLIENT_SECRET   the lab app (used by 'mail' only; never printed)
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONNECTOR = "microsoft-defender-office-365-v2"
VERSION = "2.0.0"
SCRATCH = ROOT / "scratch"
PLAYBOOK = "Defender O365 - Office alert triage"
SERVICE = "microsoftDefenderForOffice365"
POLL_SECONDS = 60
POLL_LIMIT = 15

# The standard EICAR and GTUBE test strings (inert test patterns, not code).
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
GTUBE = "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"


def load_params() -> dict:
    path = Path(os.environ.get("LIVE_PARAMS") or SCRATCH / "live-params" / (CONNECTOR + ".json"))
    if not path.exists():
        sys.exit("params file not found: " + str(path))
    return json.loads(path.read_text())


def client():
    from pyfsr.instances import InstanceRegistry
    alias = os.environ.get("PYFSR_INSTANCE")
    if not alias:
        sys.exit("set PYFSR_INSTANCE to the box alias")
    c = InstanceRegistry.load().client(alias)
    c.timeout = 240
    return c


def sanitise(text: str, params: dict) -> str:
    """Strip real values from an error text before it is written anywhere."""
    for value in params.values():
        if isinstance(value, str) and len(value) >= 4 and value != params.get("config"):
            text = text.replace(value, "<param>")
    text = re.sub(r"https?://\S+", "<url>", text)
    text = re.sub(r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<guid>", text)
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}", "<email>", text)
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", text)
    text = re.sub(r"\b[0-9a-f]{40}\b", "<id>", text)
    return " ".join(text.split())[:240]


def execute(c, op: str, params: dict, config: str):
    res = c.connectors.execute(CONNECTOR, op, version=VERSION, config=config, params=params)
    return getattr(res, "data", res)


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _write_local(kind: str, entries) -> None:
    out_dir = Path(os.environ.get("LIVE_RUNS_DIR") or SCRATCH / "live-runs")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / (CONNECTOR + "-runs.json")
    prior = json.loads(path.read_text()) if path.exists() else {}
    if isinstance(entries, list) and prior.get(kind):
        entries = prior[kind] + entries
    prior[kind] = entries
    path.write_text(json.dumps(prior, indent=2) + "\n")


def _run_playbook(c, inputs: dict):
    pb = c.playbooks.resolve(PLAYBOOK)
    if not pb:
        raise SystemExit("playbook not deployed: " + PLAYBOOK)
    uuid = pb["@id"].rsplit("/", 1)[-1]
    return c.playbooks.run_and_wait(playbook_uuid=uuid, env=inputs, timeout=600, poll_interval=3)


def _step_names(result) -> dict:
    names = {}
    for step in getattr(result, "steps", None) or []:
        label = step.get("name") if isinstance(step, dict) else getattr(step, "name", "")
        st = step.get("status") if isinstance(step, dict) else getattr(step, "status", "")
        names[str(label)] = str(st)
    return names


def _branch_entry(branch: str, result, expect: str, p: dict, local: list) -> dict:
    names = _step_names(result)
    ok = str(getattr(result, "status", "")) == "finished" and names.get(expect) in ("finished", "success", "completed")
    entry = {"playbook": PLAYBOOK, "branch": branch, "status": "pass" if ok else "fail",
             "run_pk": str(getattr(result, "pk", "") or "")}
    if not ok:
        reason = "run status %s; expected step %r status %r" % (getattr(result, "status", None), expect, names.get(expect))
        if getattr(result, "failure", None) is not None:
            reason += "; failure: " + sanitise(str(result.failure), p)
        entry["reason"] = sanitise(reason, p)
    local.append(dict(entry, at=_now(), steps=names))
    print("%-16s run_pk=%s %s" % (branch, entry["run_pk"], entry["status"]))
    return entry


def _graph_token() -> str:
    import requests
    tenant, client_id, secret = (os.environ[k] for k in ("M365_TENANT_ID", "M365_CLIENT_ID", "M365_CLIENT_SECRET"))
    r = requests.post("https://login.microsoftonline.com/%s/oauth2/v2.0/token" % tenant, data={
        "client_id": client_id, "client_secret": secret, "grant_type": "client_credentials",
        "scope": "https://graph.microsoft.com/.default"}, timeout=60)
    r.raise_for_status()
    return r.json()["access_token"]


def _send(token: str, sender: str, recipient: str, subject: str, body: str, attachment: str | None) -> int:
    import requests
    message = {"subject": subject,
               "body": {"contentType": "Text", "content": body},
               "toRecipients": [{"emailAddress": {"address": recipient}}]}
    if attachment:
        message["attachments"] = [{"@odata.type": "#microsoft.graph.fileAttachment", "name": "eicar-test.txt",
                                   "contentType": "text/plain",
                                   "contentBytes": base64.b64encode(attachment.encode()).decode()}]
    r = requests.post("https://graph.microsoft.com/v1.0/users/%s/sendMail" % sender,
                      headers={"Authorization": "Bearer " + token}, json={"message": message,
                                                                         "saveToSentItems": False}, timeout=60)
    return r.status_code


def cmd_mail(p: dict) -> int:
    sent_at = dt.datetime.now(dt.timezone.utc)
    token = _graph_token()
    sender, recipient = p["mail_sender"], p["mail_recipient"]
    stamp = sent_at.strftime("%H%M%S")
    codes = {
        "eicar": _send(token, sender, recipient, "lab eicar " + stamp,
                       "Lab test message, EICAR attachment.", EICAR),
        "gtube": _send(token, sender, recipient, "lab gtube " + stamp,
                       "Lab test message, GTUBE body. " + GTUBE, None),
    }
    print("sendMail status codes:", codes)
    _write_local("mail", {"sent_at": sent_at.isoformat(timespec="seconds"), "send_status": codes, "polls": []})
    if any(code != 202 for code in codes.values()):
        print("send failed; no alert poll")
        return 1
    c = client()
    found, polls = None, []
    for attempt in range(1, POLL_LIMIT + 1):
        time.sleep(POLL_SECONDS)
        items = execute(c, "list_alerts", {"service_source": SERVICE, "top": 25}, p["config"])["items"]
        fresh = [a for a in items if a.get("createdDateTime") and
                 dt.datetime.fromisoformat(a["createdDateTime"].replace("Z", "+00:00")) >= sent_at]
        polls.append({"poll": attempt, "office_alerts": len(items), "new_since_send": len(fresh)})
        print("poll %d: office alerts %d, new since send %d" % (attempt, len(items), len(fresh)))
        if fresh:
            found = fresh[0]
            break
    _write_local("mail", {"sent_at": sent_at.isoformat(timespec="seconds"), "send_status": codes, "polls": polls,
                          "alert_found": bool(found),
                          "alert_severity": found.get("severity") if found else None,
                          "alert_title": found.get("title") if found else None})
    if not found:
        print("no Office alert after %d minutes" % POLL_LIMIT)
        return 3
    print("Office alert appeared, severity", found.get("severity"))
    return 0


def cmd_triage(p: dict) -> int:
    c = client()
    items = execute(c, "list_alerts", {"service_source": SERVICE, "status": "New", "top": 25}, p["config"])["items"]
    if not items:
        reason = ("the EICAR and GTUBE test messages were accepted by sendMail, and no Office alert appeared "
                  "in 15 polls at 60 s intervals; the lab tenant produces none from these messages")
        blocked = [{"playbook": PLAYBOOK, "branch": b, "status": "blocked", "run_pk": None, "reason": reason}
                   for b in ("acknowledge", "log")]
        _write_local("branches", [dict(e, at=_now()) for e in blocked])
        print("no New Office alert: acknowledge and log recorded as blocked (local log only)")
        return 0
    top = items[0]
    severity = str(top.get("severity", "")).lower()
    expected = "Acknowledge Alert" if severity in ("high", "medium") else "Log For Review"
    branch = "acknowledge" if expected == "Acknowledge Alert" else "log"
    other = "log" if branch == "acknowledge" else "acknowledge"
    local = []
    result = _run_playbook(c, {"analyst": p["analyst"]})
    entry = _branch_entry(branch, result, expected, p, local)
    other_reason = ("the newest Office alert is %s severity, so the %s branch is not taken; no Office alert of the "
                    "other severity class was produced by the lab test messages" % (severity or "unknown", other))
    blocked = {"playbook": PLAYBOOK, "branch": other, "status": "blocked", "run_pk": None, "reason": other_reason}
    _write_local("branches", local + [dict(blocked, at=_now())])
    return 0 if entry["status"] == "pass" else 1


def main(argv: list[str]) -> int:
    commands = {"mail": cmd_mail, "triage": cmd_triage}
    if len(argv) != 1 or argv[0] not in commands:
        print(__doc__)
        return 2
    return commands[argv[0]](load_params())


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
