#!/usr/bin/env python3
"""Run the Office alert triage playbook live on a FortiSOAR box, one run per branch, and print the step results.

Runs go through pyfsr playbooks.run_and_wait with the inputs as top-level trigger keys (env=). The branch is
chosen by what the tenant holds: 'none' needs no Office alerts; 'acknowledge' and 'log' need an Office alert of
high/medium or of another severity (see the README on producing one).

Usage:
  live_runs.py none                 # no Office alerts in the tenant (or none new)
  live_runs.py acknowledge          # the most recent new Office alert is high or medium
  live_runs.py log                  # the most recent new Office alert is low or informational

Environment: PYFSR_INSTANCE (required); LAB_ANALYST (the assignee for an acknowledged alert, a lab account).
"""
from __future__ import annotations

import os
import sys

PLAYBOOK = "Defender O365 - Office alert triage"


def client():
    from pyfsr.instances import InstanceRegistry
    alias = os.environ.get("PYFSR_INSTANCE")
    if not alias:
        sys.exit("set PYFSR_INSTANCE to the box alias")
    c = InstanceRegistry.load().client(alias)
    c.timeout = 240
    return c


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in ("none", "acknowledge", "log"):
        print(__doc__)
        return 2
    analyst = os.environ.get("LAB_ANALYST", "")
    c = client()
    pb = c.playbooks.resolve(PLAYBOOK)
    if not pb:
        sys.exit("playbook not deployed: " + PLAYBOOK)
    uuid = pb["@id"].rsplit("/", 1)[-1]
    result = c.playbooks.run_and_wait(playbook_uuid=uuid, env={"analyst": analyst}, timeout=600, poll_interval=3)
    status = getattr(result, "status", None) or (result.get("status") if isinstance(result, dict) else None)
    print(argv[0], "| run status:", status)
    for step in getattr(result, "steps", None) or []:
        label = step.get("name") if isinstance(step, dict) else getattr(step, "name", "")
        st = step.get("status") if isinstance(step, dict) else getattr(step, "status", "")
        print("    %-30s %s" % (str(label)[:30], st))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
