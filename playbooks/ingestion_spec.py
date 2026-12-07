#!/usr/bin/env python3
"""Generate playbooks/ingestion.yaml: the Data Ingestion Wizard collection for Defender for Office 365 alerts.

Built from fsr_playbooks.ingestion_template (the framework's three-playbook chain: Init Macros, Fetch, Ingest).
The template's Fetch step is a Utilities REST stand-in; this script swaps that one step for the connector's own
``list_alerts`` operation and keeps the step name, so the template's wiring (watermark, lagged window, cap, Save
Result, Create Record upsert) stays as shipped.

Alerts land in the FortiSOAR ``alerts`` module. The source id is ``mdo-`` followed by the Graph alert id. The prefix
keeps this connector's records apart from the same alert ingested by the Microsoft Graph API Security v2 connector
(its sourceId is the bare id), since FortiSOAR's alerts.sourceId is unique.

Regenerate with the framework's interpreter (it owns the template):

    PYTHONPATH=<fsr_playbooks checkout>:<pyfsr src> ~/PycharmProjects/fsr-playbook-framework/.venv/bin/python playbooks/ingestion_spec.py

Then run ``python3 playbooks/build.py`` to compile both YAML sources into playbooks.json.
"""
from __future__ import annotations

import json
import pathlib
import sys

from fsr_playbooks.ingestion_template import IngestionSpec, _Dumper, _Literal, ingestion_template
import yaml

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "ingestion.yaml"
CONNECTOR = "microsoft-defender-office-365-v2"
SERVICE_SOURCE = "microsoftDefenderForOffice365"
SOURCE_ID_PREFIX = "mdo-"

# Synthetic record: the Data Mapping preview and the offline mock both read it. No nulls or booleans (Jinja
# would render them wrong inside the preview's literal).
SAMPLE_ALERT = {
    "id": "sample-alert-0001",
    "title": "Sample Office alert (preview)",
    "severity": "medium",
    "status": "new",
    "classification": "unknown",
    "determination": "unknown",
    "serviceSource": SERVICE_SOURCE,
    "createdDateTime": "2026-01-01T00:00:00Z",
    "lastUpdateDateTime": "2026-01-01T00:00:00Z",
}

FETCH_COMMENT = (
    "Office alerts updated since the watermark. list_alerts filters on serviceSource and lastUpdateDateTime, "
    "follows the Graph pages up to Maximum Records Per Run and returns them as items; Create Record upserts on "
    "sourceId (mdo- plus the alert id). Status and state are create-only, so an analyst's triage in FortiSOAR is "
    "never reset by a later pull. The window has no upper bound: the watermark is the lagged clock read before "
    "the fetch, so nothing updated after it is skipped."
)


def build_spec() -> IngestionSpec:
    return IngestionSpec(
        slug=CONNECTOR,
        label="Microsoft Defender for Office 365 v2",
        # Stand-in URL: replaced by the connector step below. Kept so the template validates.
        url="https://unused.invalid/",
        module="alerts",
        source_id_field="id",
        records_path="items",
        name_template="{{ vars.item.title | default('Untitled alert') | truncate(250) }}",
        description_template=(
            "Microsoft Defender for Office 365 alert {{ vars.item.id | default('') | string | e }}, vendor status "
            "{{ vars.item.status | default('unknown') | string | e }}, service "
            "{{ vars.item.serviceSource | default('unknown') | string | e }}."
        ),
        severity_field="severity",
        severity_map={"informational": "Low", "low": "Low", "medium": "Medium", "high": "High"},
        default_severity="Medium",
        # The mdo- prefix keeps this connector's records distinct from the Graph API Security
        # v2 connector's records for the same alert (FortiSOAR alerts.sourceId is unique).
        source_id_prefix=SOURCE_ID_PREFIX,
        # Email-security alerts: the category is a MITRE stage name (InitialAccess seen);
        # Malware routes onto its own AlertType item and everything else lands Suspicious
        # Email, the honest type for an email-security source. The vendor alert lifecycle
        # moves (inProgress, resolved), so status follows it on update; analyst state stays
        # create-only, so triage is never reset.
        type_field="category",
        type_map={"malware": "Malware"},
        default_type="Suspicious Email",
        status_field="status",
        status_map={"inprogress": "Investigating", "resolved": "Closed"},
        sample_record=SAMPLE_ALERT,
        backfill_days=7,
        max_items=500,
        lag_seconds=60,
        version="2.0.3",
        # Distinct from the shipped sample collection: both are installed from one playbooks.json.
        collection="Sample - Microsoft Defender for Office 365 v2 Ingestion - 2.0.3",
    )


def connector_fetch(doc: dict) -> dict:
    """Replace the template's REST stand-in in the Fetch playbook with list_alerts."""
    fetch_pb = next(p for p in doc["playbooks"] if p["name"].startswith("> ") and p["name"].endswith(" > Fetch"))
    fetch_pb["description"] = (
        "Reads the last-pull-time watermark and fetches Defender for Office 365 alerts since then, "
        "through the connector's list_alerts operation (service source microsoftDefenderForOffice365).")
    idx = next(i for i, s in enumerate(fetch_pb["steps"]) if s["name"] == "Fetch")
    mock = {"data": {"count": 1, "items": [SAMPLE_ALERT]}}
    fetch_pb["steps"][idx] = {
        "name": "Fetch",
        "type": "connector",
        "connector": CONNECTOR,
        "operation": "list_alerts",
        "config": "",
        "comment": FETCH_COMMENT,
        "params": {
            "service_source": SERVICE_SOURCE,
            "odata_filter": "lastUpdateDateTime ge {{ vars.window_from }}",
            "top": "{{ vars.max_items }}",
        },
        "mock_result": _Literal(json.dumps(mock, indent=2) + "\n"),
        "next": "Within Cap",
    }
    return doc


def render() -> str:
    """The ingestion collection as YAML text (what ingestion.yaml holds)."""
    doc = connector_fetch(ingestion_template(build_spec()))
    header = (
        "# Data ingestion playbooks for Microsoft Defender for Office 365 v2 (microsoft-defender-office-365-v2).\n"
        "# Generated by playbooks/ingestion_spec.py from fsr_playbooks.ingestion_template.\n"
        "# Fetch is the connector's list_alerts operation; Create Record upserts alerts on mdo- plus the alert id.\n\n"
    )
    return header + yaml.dump(doc, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100)


def main() -> int:
    OUT.write_text(render(), encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
