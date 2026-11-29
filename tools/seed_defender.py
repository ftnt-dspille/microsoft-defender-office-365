#!/usr/bin/env python3
"""Seed the Defender for Office 365 live test: resolve one resolved alert and the analyst, idempotently.

Writes scratch/seed.json (gitignored) for the live harness. The file holds an alert id and a UPN from the lab,
so it never goes into tracked files. The seed only reads: it creates and deletes nothing on the box or in the
tenant. The live spec changes the classification of the seeded alert and then restores the value this seed read.

Usage (through make, which loads the lab environment with envrun):
    make seed INSTANCE=<pyfsr-alias> LIVE_ENV=<envrun file>

Environment:
    PYFSR_INSTANCE / --instance   box alias (required; no default box)
    M365_TEST_USER_UPN            UPN of the lab test user, passed as the analyst input of the triage playbook
    DEFENDER_PROTECTED_PREFIXES   comma-separated UPN prefixes of protected accounts (required; set in the
                                  envrun file, never in tracked files). The seed refuses to run without them.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SEED = REPO / "scratch" / "seed.json"
CONN = "microsoft-defender-office-365-v2"
CONFIG = "M365 Lab"


def _data(client, op: str, params: dict):
    out = client.connectors.execute(CONN, op, version=client.connectors.resolve_version(CONN),
                                    config=CONFIG, params=params)
    status = getattr(out, "status", None)
    if str(status or "Success").lower() != "success":
        raise SystemExit("seed refused: %s returned %s" % (op, getattr(out, "message", None) or status))
    return getattr(out, "data", out)


def _protected(upn: str, prefixes: list[str]) -> bool:
    local = upn.lower().split("@", 1)[0]
    return any(local.startswith(p) for p in prefixes)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--instance", default=os.environ.get("PYFSR_INSTANCE", ""))
    args = ap.parse_args(argv)
    if not args.instance:
        ap.error("needs --instance or PYFSR_INSTANCE (no default box)")
    prefixes = [p.strip().lower() for p in os.environ.get("DEFENDER_PROTECTED_PREFIXES", "").split(",") if p.strip()]
    if not prefixes:
        print("seed refused: set DEFENDER_PROTECTED_PREFIXES (protected account prefixes) in the envrun file",
              file=sys.stderr)
        return 2

    analyst = os.environ.get("M365_TEST_USER_UPN", "").strip()
    if not analyst:
        print("seed: M365_TEST_USER_UPN is not set (pass LIVE_ENV=<envrun file>)", file=sys.stderr)
        return 2
    if _protected(analyst, prefixes):
        print("seed refused: the analyst is a protected account", file=sys.stderr)
        return 2

    from pyfsr.instances import InstanceRegistry

    client = InstanceRegistry.load().client(args.instance)
    if not client.connectors.resolve_config(CONN, CONFIG):
        print("seed: configuration %r is not on the box (create it first, see README)" % CONFIG, file=sys.stderr)
        return 2

    # The lab tenant holds no Office alert (see the README), so the change-and-revert uses a resolved alert of any
    # Defender or identity service, as the sweep did.
    items = _data(client, "list_alerts", {"status": "Resolved", "top": 25})["items"]
    alert_id = next((a["id"] for a in items if a.get("id")), None)
    if not alert_id:
        print("seed: no resolved alert to use for the classification change", file=sys.stderr)
        return 1
    alert = _data(client, "get_alert", {"alert_id": alert_id})
    # Graph reports no classification on some alerts; "unknown" is the value the connector sends back for that.
    classification = alert.get("classification") or "unknown"

    seed = json.loads(SEED.read_text()) if SEED.is_file() else {}
    seed.update({
        "analyst": analyst,
        "test_alert_id": alert_id,
        "test_alert_classification": classification,
    })
    SEED.parent.mkdir(parents=True, exist_ok=True)
    SEED.write_text(json.dumps(seed, indent=2) + "\n", encoding="utf-8")
    print("seeded %s (analyst, one resolved alert, its classification)" % SEED)
    return 0


if __name__ == "__main__":
    sys.exit(main())
