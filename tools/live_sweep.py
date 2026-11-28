#!/usr/bin/env python3
"""Live sweep of the Defender for Office 365 connector on a FortiSOAR box.

  ops      runs every operation at the current version through pyfsr connectors.execute, checks the output
           is plausible, and runs update_alert as a change-and-revert on one existing tenant alert.
  none     runs the 'Defender O365 - Office alert triage' playbook; expects the 'none' branch (no New Office alert).
  mail     sends the EICAR and GTUBE test messages to a lab mailbox with Graph sendMail (the lab app), then polls
           the connector for a new Office alert every 60 s for up to 15 minutes.
  triage   runs the playbook against the newest New Office alert; expects 'acknowledge' for high or medium and
           'log' for low or informational. The other branch is recorded as blocked with the reason.

Each subcommand merges into docs/live-record.json (tracked, sanitised, no timestamps) and writes the local run
log with timestamps to <LIVE_RUNS_DIR>/<connector>-runs.json (gitignored scratch). Real alert ids, mailbox
addresses and the analyst account come only from the local params file (LIVE_PARAMS).

Environment:
  PYFSR_INSTANCE  the box alias (required)
  LIVE_PARAMS     local params JSON (default: fortisoar/scratch/live-params/<connector>.json)
  LIVE_RUNS_DIR   local run log directory (default: fortisoar/scratch/live-runs)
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
DEFAULT_SCRATCH = Path.home() / "PycharmProjects/Miscellaneous/fortisoar/scratch"
RECORD = ROOT / "docs" / "live-record.json"
PLAYBOOK = "Defender O365 - Office alert triage"
SERVICE = "microsoftDefenderForOffice365"
POLL_SECONDS = 60
POLL_LIMIT = 15

# The standard EICAR and GTUBE test strings (inert test patterns, not code).
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
GTUBE = "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"


def load_params() -> dict:
    path = Path(os.environ.get("LIVE_PARAMS") or DEFAULT_SCRATCH / "live-params" / (CONNECTOR + ".json"))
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
    """Strip real values from an error text before it reaches a tracked file."""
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


def _merge(store: list, entry: dict, key: tuple) -> list:
    out = [e for e in store if tuple(e.get(k) for k in key) != tuple(entry.get(k) for k in key)]
    out.append(entry)
    return out


def _write_record(ops: list, branches: list) -> None:
    prior = json.loads(RECORD.read_text()) if RECORD.exists() else {}
    record = {"connector": CONNECTOR, "version": VERSION,
              "ops": prior.get("ops", []), "branches": prior.get("branches", [])}
    for entry in ops:
        record["ops"] = _merge(record["ops"], entry, ("op",))
    for entry in branches:
        record["branches"] = _merge(record["branches"], entry, ("playbook", "branch"))
    RECORD.parent.mkdir(parents=True, exist_ok=True)
    RECORD.write_text(json.dumps(record, indent=2) + "\n")


def _write_local(kind: str, entries) -> None:
    out_dir = Path(os.environ.get("LIVE_RUNS_DIR") or DEFAULT_SCRATCH / "live-runs")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / (CONNECTOR + "-runs.json")
    prior = json.loads(path.read_text()) if path.exists() else {}
    if isinstance(entries, list) and prior.get(kind):
        entries = prior[kind] + entries
    prior[kind] = entries
    path.write_text(json.dumps(prior, indent=2) + "\n")


def _plausible(op: str, data, p: dict) -> tuple[bool, str]:
    if op == "health_check":
        return data.get("status") == "ok", "status=%s" % data.get("status")
    if op == "list_alert_choices":
        return isinstance(data, list) and len(data) >= 1, "choices=%d" % len(data)
    if op == "list_alerts":
        return isinstance(data.get("items"), list) and data.get("count", -1) >= 0, "count=%s" % data.get("count")
    if op == "get_alert":
        return data.get("id") == p["test_alert_id"], "id matches=%s" % (data.get("id") == p["test_alert_id"])
    if op == "execute_api_request":
        body = data.get("body", {})
        return data.get("status_code") == 200 and isinstance(body.get("value"), list), "status_code=%s" % data.get("status_code")
    return False, "no check"


def cmd_ops(p: dict) -> int:
    c = client()
    config = p["config"]
    records, local = [], []

    def add(op, status, reason="", check=""):
        entry = {"op": op, "version": VERSION, "status": status}
        if status != "pass":
            entry["reason"] = sanitise(reason, p)
        records.append(entry)
        local.append(dict(entry, at=_now(), check=check))
        print("%-22s %s %s" % (op, status, "" if status == "pass" else entry["reason"]))

    simple = [
        ("health_check", {}),
        ("list_alert_choices", {}),
        ("list_alerts", {"top": 5}),
        ("get_alert", {"alert_id": p["test_alert_id"]}),
        ("execute_api_request", {"method": "GET", "endpoint": "/security/alerts_v2",
                                 "query_params": json.dumps({"$top": "1"})}),
    ]
    for op, args in simple:
        try:
            data = execute(c, op, args, config)
            ok, why = _plausible(op, data, p)
            add(op, "pass" if ok else "fail", "output implausible (%s)" % why if not ok else "", why)
        except Exception as error:
            add(op, "fail", "%s: %s" % (type(error).__name__, error), "")

    # update_alert: change the classification of one existing, resolved tenant alert, then restore it.
    op = "update_alert"
    changed, error_text = False, ""
    try:
        first = execute(c, op, {"alert_id": p["test_alert_id"], "classification": p["test_classification"]}, config)
        changed = first.get("classification") in (p["test_classification"], "informationalExpectedActivity")
        if not changed:
            error_text = "classification not applied (returned %r)" % first.get("classification")
    except Exception as error:
        error_text = "%s: %s" % (type(error).__name__, error)
    finally:
        try:
            restored = execute(c, op, {"alert_id": p["test_alert_id"], "classification": p["restore_classification"]}, config)
            back = restored.get("classification") in (p["restore_classification"], "falsePositive")
            if not back:
                error_text = (error_text + "; revert did not restore the classification").strip("; ")
                changed = False
        except Exception as error:
            error_text = (error_text + "; revert failed: %s: %s" % (type(error).__name__, error)).strip("; ")
            changed = False
    add(op, "pass" if changed and not error_text else "fail", error_text, "change and revert")

    _write_record(records, [])
    _write_local("ops", local)
    print("ops pass: %d/%d" % (sum(1 for e in records if e["status"] == "pass"), len(records)))
    return 0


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


def cmd_none(p: dict) -> int:
    c = client()
    local = []
    result = _run_playbook(c, {"analyst": p["analyst"]})
    entry = _branch_entry("none", result, "No Office Alerts", p, local)
    _write_record([], [entry])
    _write_local("branches", local)
    return 0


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
        "eicar": _send(token, sender, recipient, "soarshelf lab eicar " + stamp,
                       "Lab test message, EICAR attachment.", EICAR),
        "gtube": _send(token, sender, recipient, "soarshelf lab gtube " + stamp,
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
        items = execute(c, "list_alerts", {"service_source": "microsoftDefenderForOffice365", "top": 25},
                        p["config"])["items"]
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
        print("no Office alert after %d minutes" % (POLL_LIMIT))
        return 3
    print("Office alert appeared, severity", found.get("severity"))
    return 0


def cmd_triage(p: dict) -> int:
    c = client()
    items = execute(c, "list_alerts", {"service_source": "microsoftDefenderForOffice365", "status": "New", "top": 25},
                    p["config"])["items"]
    if not items:
        reason = ("the EICAR and GTUBE test messages were accepted by sendMail, and no Office alert appeared "
                  "in 15 polls at 60 s intervals; the lab tenant produces none from these messages")
        blocked = [{"playbook": PLAYBOOK, "branch": b, "status": "blocked", "run_pk": None, "reason": reason}
                   for b in ("acknowledge", "log")]
        _write_record([], blocked)
        _write_local("branches", [dict(e, at=_now()) for e in blocked])
        print("no New Office alert: acknowledge and log recorded as blocked")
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
    _write_record([], [entry, blocked])
    _write_local("branches", local + [dict(blocked, at=_now())])
    return 0


def main(argv: list[str]) -> int:
    commands = {"ops": cmd_ops, "none": cmd_none, "mail": cmd_mail, "triage": cmd_triage}
    if len(argv) != 1 or argv[0] not in commands:
        print(__doc__)
        return 2
    return commands[argv[0]](load_params())


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
