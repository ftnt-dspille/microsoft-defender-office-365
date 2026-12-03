#!/usr/bin/env python3
"""Live proof for the Data Ingestion Wizard collection: Defender for Office 365 alerts become FortiSOAR alerts.

Runs the wizard's own ingest path on one box (trigger_ingestion, the Trigger Ingestion Now button) and checks the
outcome against Defender itself and against the alerts module:

  C1 first pull       every Office alert in the window becomes one alert, keyed on mdo- plus its id, and the
                      last-pull-time watermark advances
  C2 re-pull          nothing new: no new alert records, no duplicates, the watermark still advances
  C3 in-place update  an ingested alert changes in place (same record id, no duplicate), the vendor status shows in
                      the description, and the analyst's own alert status is left alone; the Graph status is restored
  C4 mapping preview  the Data Mapping preview (env_setup) runs Return Sample and writes no alerts and does not move
                      the watermark

Expected alerts come from the connector's own list_alerts over the same window the playbook reads. The lab trial may
hold no Office alerts: then C1 fails with that reason (nothing to prove) and C3 has no alert to change. Nothing is
printed except counts, ids, statuses and timestamps. The schedule is never enabled here.

Environment (read at run time, never printed):
  PYFSR_INSTANCE         pyfsr instance alias of the FortiSOAR box (required)
  LIVE_CONFIG            connector configuration name (default "M365 Lab")
  LIVE_INGEST_EVIDENCE   local evidence file (default scratch/ingestion-evidence.json, gitignored)

Flags: --reset (replace the per-configuration ingestion clone first), --c3c4 (run only C3 and C4).
Run through make: make ingestion INSTANCE=<alias> LIVE_ENV=<envrun file>
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CONNECTOR = "microsoft-defender-office-365-v2"
CONFIG_DEFAULT = "M365 Lab"
SERVICE = "microsoftDefenderForOffice365"
LABEL = "Microsoft Defender for Office 365 v2"
MACRO_STEM = "MicrosoftDefenderforOffice365v2LastPullTime_"
OK_RUN = {"Succeeded", "finished"}
BACKFILL_DAYS = 7
MAX_ITEMS = 500
WAIT_S = 900
SOURCE_PREFIX = "mdo-"
EVIDENCE = Path(os.environ.get("LIVE_INGEST_EVIDENCE") or REPO / "scratch" / "ingestion-evidence.json")
GRAPH_STATUS = {"New": "new", "In Progress": "inProgress", "Resolved": "resolved"}
CONNECTOR_STATUS = {v: k for k, v in GRAPH_STATUS.items()}


def _now_stamp(shift_days: int = 0, shift_seconds: int = 0) -> str:
    t = datetime.now(timezone.utc) + timedelta(days=shift_days, seconds=shift_seconds)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Harness:
    def __init__(self, client, config: str):
        self.c = client
        self.config = config
        self.version = self.c.connectors.resolve_version(CONNECTOR)
        status = self.c.connectors.ingestion_status(CONNECTOR, config=config, live_schedule=True)
        if not status.configured:
            raise SystemExit("ingestion is not set up for this configuration: run make ingestion-setup first")
        self.status = status
        self.macro = MACRO_STEM + status.playbooks.fetch.uuid.replace("-", "_")
        self.ingest_uuid = status.playbooks.ingest.uuid
        self.results: list[dict] = []
        self.evidence: dict = {"connector": CONNECTOR, "version": self.version, "config": config,
                               "schedule_enabled_before": status.schedule_enabled,
                               "started": _now_stamp(), "checks": [], "runs": []}

    # --- reads ---------------------------------------------------------------------------------
    def defender(self, op: str, **params):
        out = self.c.connectors.execute(CONNECTOR, op, version=self.version, config=self.config, params=params)
        status = str(getattr(out, "status", None) or "Success").lower()
        if status != "success":
            raise SystemExit(f"{op} refused: {getattr(out, 'message', None) or status}")
        return getattr(out, "data", out)

    def office_alerts_since(self, stamp: str) -> dict[str, dict]:
        """sourceId (mdo- plus the id) -> Graph alert, for every Office alert the playbook's window reads."""
        body = self.defender("list_alerts", service_source=SERVICE, top=MAX_ITEMS,
                             odata_filter=f"lastUpdateDateTime ge {stamp}")
        return {SOURCE_PREFIX + str(a["id"]): a for a in body.get("items") or []}

    def watermark(self) -> str | None:
        try:
            return self.c.wf_tools.dynamic_variable(self.macro)
        except Exception:  # noqa: BLE001 - a missing variable is the cold-start state
            return None

    def alerts(self) -> list[dict]:
        """Every alert this connector's wizard writes (source = the collection's label)."""
        resp = self.c.get("/api/3/alerts", params={"source": LABEL, "$limit": 1000})
        total = int(resp.get("hydra:totalItems") or 0)
        members = resp.get("hydra:member") or []
        if total > len(members):
            raise SystemExit(f"more than {len(members)} alerts from {LABEL}: raise the page size in the harness")
        return [a for a in members if a.get("source") == LABEL]

    @staticmethod
    def by_source_id(alerts: list[dict]) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for a in alerts:
            out.setdefault(str(a.get("sourceId")), []).append(a)
        return out

    @staticmethod
    def record_id(alert: dict) -> str:
        return alert.get("uuid") or str(alert.get("@id", "")).rsplit("/", 1)[-1]

    # --- writes the checks perform -------------------------------------------------------------
    def trigger_and_wait(self, label: str) -> dict:
        started = time.time()
        task = self.c.connectors.trigger_ingestion(CONNECTOR, config=self.config)
        task_id = task.get("task_id") if isinstance(task, dict) else getattr(task, "task_id", None)
        node = self.c.playbooks.wait_for_task(task_id, timeout=WAIT_S, poll_interval=5)
        rec = {"label": label, "task_id": task_id, "status": getattr(node, "status", None),
               "seconds": round(time.time() - started, 1)}
        self.evidence["runs"].append(rec)
        return rec

    def check(self, name: str, ok: bool, **detail) -> None:
        row = {"check": name, "ok": bool(ok), **detail}
        self.evidence["checks"].append(row)
        print(("PASS " if ok else "FAIL ") + name + " " + json.dumps(detail, default=str, sort_keys=True))

    # --- the checks ----------------------------------------------------------------------------
    def run(self, only_c3c4: bool) -> int:
        self.check_setup()
        if only_c3c4:
            self.check_in_place(self.by_source_id(self.alerts()))
            self.check_preview(self.alerts(), self.watermark())
        else:
            self.check_pulls()
        self.evidence["finished"] = _now_stamp()
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE.write_text(json.dumps(self.evidence, indent=2, default=str))
        failed = [c["check"] for c in self.evidence["checks"] if not c["ok"]]
        print(f"evidence: {EVIDENCE}")
        return 1 if failed else 0

    def check_setup(self) -> None:
        st = self.c.connectors.ingestion_status(CONNECTOR, config=self.config, live_schedule=True)
        self.check("preflight: schedule is disabled", st.schedule_enabled is False and st.configured,
                   version=self.version, configured=st.configured, schedule_enabled=st.schedule_enabled)

    def check_pulls(self) -> None:
        before = self.alerts()
        base_ids = {str(a["sourceId"]) for a in before if a.get("sourceId")}
        wm0 = self.watermark()
        window1 = wm0 or _now_stamp(shift_days=-BACKFILL_DAYS)
        expected1 = self.office_alerts_since(window1)

        # C1: first pull (or the next one after the watermark)
        r1 = self.trigger_and_wait("pull")
        after1 = self.alerts()
        by1 = self.by_source_id(after1)
        new1 = set(by1) - base_ids
        wm1 = self.watermark()
        dups1 = sum(1 for v in by1.values() if len(v) > 1)
        expected_new = set(expected1) - base_ids
        self.check("C1 pull creates one alert per Office alert in the window",
                   r1["status"] in OK_RUN and bool(expected1) and set(expected1) <= set(by1)
                   and dups1 == 0 and new1 == expected_new and wm1 is not None and (wm0 is None or wm1 > wm0),
                   run=r1["task_id"], run_status=r1["status"], office_alerts_in_window=len(expected1),
                   alerts_before=len(before), alerts_after=len(after1), alerts_new=len(new1),
                   duplicate_source_ids=dups1, watermark_before=wm0, watermark_after=wm1, window_from=window1,
                   note="no Office alert in the window: nothing to prove" if not expected1 else None)

        # C2: re-pull with nothing new
        expected2 = self.office_alerts_since(wm1 or window1)
        n_before2 = len(after1)
        r2 = self.trigger_and_wait("re-pull")
        after2 = self.alerts()
        by2 = self.by_source_id(after2)
        wm2 = self.watermark()
        new2 = len(after2) - n_before2
        expected_new2 = set(expected2) - set(by1)
        self.check("C2 re-pull creates only new Office alerts, no duplicates",
                   r2["status"] in OK_RUN and new2 == len(expected_new2)
                   and sum(1 for v in by2.values() if len(v) > 1) == 0
                   and wm2 is not None and (wm1 is None or wm2 > wm1),
                   run=r2["task_id"], run_status=r2["status"], office_alerts_in_window=len(expected2),
                   alerts_before=n_before2, alerts_after=len(after2), alerts_new=new2,
                   expected_new=len(expected_new2), watermark_before=wm1, watermark_after=wm2)

        self.check_in_place(by2)
        # Fresh reads: C3's re-pull legitimately advanced the watermark; a stale baseline
        # here would blame C3's real runs for C4's (non-)movement.
        self.check_preview(self.alerts(), self.watermark())

    def check_in_place(self, by_id: dict[str, list[dict]]) -> None:
        target = next((k for k in by_id if k.startswith(SOURCE_PREFIX)), None)
        if target is None:
            self.check("C3 in-place update", False, reason="no ingested Office alert to update")
            return
        alert = by_id[target][0]
        rec_id = self.record_id(alert)
        alert_id = target[len(SOURCE_PREFIX):]
        analyst = self.analyst_status()
        self.c.alerts.update(str(rec_id), {"status": analyst})
        before = self.c.alerts.get(str(rec_id), resolve_picklists=True)
        current = self.defender("get_alert", alert_id=alert_id).get("status")
        baseline = CONNECTOR_STATUS.get(current, "New")
        change = "Resolved" if baseline == "In Progress" else "In Progress"
        changed_vendor = GRAPH_STATUS[change]
        self.evidence["in_place_target_record"] = str(rec_id)
        try:
            self.defender("update_alert", alert_id=alert_id, status=change)
            # The ingest must read the change: wait, bounded, until Defender answers the new status.
            for _ in range(6):
                if self.defender("get_alert", alert_id=alert_id).get("status") == changed_vendor:
                    break
                time.sleep(10)
            r3 = self.trigger_and_wait("in-place update")
            same = [a for a in self.alerts() if str(a.get("sourceId")) == target]
            cur = self.c.alerts.get(str(rec_id), resolve_picklists=True)
            same_id = bool(same) and self.record_id(same[0]) == rec_id
            self.check("C3 in-place update keeps the record and the analyst status",
                       r3["status"] in OK_RUN and len(same) == 1 and same_id
                       and cur.get("status") == analyst and cur.get("state") == before.get("state")
                       and f"vendor status {changed_vendor}" in (cur.get("description") or ""),
                       run=r3["task_id"], run_status=r3["status"], matching_alerts=len(same),
                       record_id_same=same_id, analyst_status_before=before.get("status"),
                       analyst_status_after=cur.get("status"), state_before=before.get("state"),
                       state_after=cur.get("state"),
                       vendor_status_in_description=f"vendor status {changed_vendor}" in (cur.get("description") or ""))
        finally:
            self.defender("update_alert", alert_id=alert_id, status=baseline)
        reads = []
        for _ in range(6):
            reread = self.defender("get_alert", alert_id=alert_id).get("status")
            reads.append(reread)
            if reread == GRAPH_STATUS.get(baseline):
                break
            time.sleep(10)
        self.check("C3 restore: Defender alert is back at its baseline status",
                   reread == GRAPH_STATUS.get(baseline), alert_id_prefix=alert_id[:8], baseline=baseline, reads=reads)

    def analyst_status(self) -> str:
        """A non-default AlertStatus value from the box (prefers Investigating), never hard-coded."""
        pick = self.c.picklists.get_picklist("AlertStatus")
        values = [i.get("itemValue") for i in (getattr(pick, "picklists", None) or []) if i.get("itemValue")]
        if "Investigating" in values:
            return "Investigating"
        options = [v for v in values if v != "Open"]
        if not options:
            raise SystemExit(f"no non-default AlertStatus value on the box: {values}")
        return options[0]

    def check_preview(self, alerts_before: list[dict], wm_before: str | None) -> None:
        """Data Mapping preview: the ingest playbook fires with request.env_setup (the wizard's own method)."""
        resp = self.c.post(f"/api/triggers/1/notrigger/{self.ingest_uuid}", data={"request": {"env_setup": True}})
        tid = resp.get("task_id") or (resp.get("task_ids") or [None])[0]
        node = self.c.playbooks.wait(tid, timeout=WAIT_S, interval=5)
        tree = self.c.playbooks.run_tree(tid)
        status = getattr(node, "status", None) or getattr(tree, "status", None)
        self.evidence["runs"].append({"label": "mapping preview (env_setup)", "task_id": tid, "status": status})
        steps = {}
        try:
            steps = self.c.playbooks.run_env(str(tree.pk)).steps
        except Exception:  # noqa: BLE001 - step results need debug logging; the step names still come back
            steps = {}
        raw = steps["Return Sample"].result if steps.get("Return Sample") else None
        sample = raw.get("sample") if isinstance(raw, dict) else None
        after = self.alerts()
        wm_after = self.watermark()
        create_status = steps["Create Record"].status if steps.get("Create Record") else "not run"
        sample_ok = isinstance(sample, dict) and bool(sample.get("title") or sample.get("id"))
        self.check("C4 mapping preview returns a sample, skips Create Record, moves nothing",
                   status in OK_RUN and sample_ok and create_status in ("not run", "skipped")
                   and len(after) == len(alerts_before) and wm_after == wm_before,
                   run=tid, run_status=status, sample_returned=sample_ok, create_record_step=create_status,
                   alerts_before=len(alerts_before), alerts_after=len(after),
                   watermark_before=wm_before, watermark_after=wm_after, steps_seen=sorted(steps))


def reset_setup(client, config: str) -> dict:
    """Replace the per-configuration ingestion clone with one built from the installed sample, schedule disabled."""
    removed = client.connectors.remove_ingestion(CONNECTOR, config=config)
    made = client.connectors.ensure_ingestion(CONNECTOR, config=config, cron="*/15 * * * *", enabled=False)
    return {"removed": str(removed)[:200], "existed_after": getattr(made, "existed", None)}


def main() -> int:
    alias = os.environ.get("PYFSR_INSTANCE", "")
    if not alias:
        print("set PYFSR_INSTANCE to the box alias", file=sys.stderr)
        return 2
    from pyfsr.instances import InstanceRegistry

    config = os.environ.get("LIVE_CONFIG") or CONFIG_DEFAULT
    client = InstanceRegistry.load().client(alias)  # one client for this process
    setup = reset_setup(client, config) if "--reset" in sys.argv else None
    harness = Harness(client, config)
    if setup:
        harness.evidence["reset"] = setup
        print("reset", setup, flush=True)
    return harness.run(only_c3c4="--c3c4" in sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
