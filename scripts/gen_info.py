#!/usr/bin/env python3
"""Generate info.json from the operation spec below (run from the repo root). The spec is the single source of
truth for operation names, parameters and outputs; tests/test_operation_coverage.py checks the rest."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME = "microsoft-defender-office-365-v2"
VERSION = "2.0.3"

CFG = [
    {"name": "tenant_id", "title": "Tenant ID", "type": "text", "required": True,
     "placeholder": "e.g. contoso.onmicrosoft.com", "description": "Microsoft Entra ID tenant (directory) ID or domain."},
    {"name": "client_id", "title": "Client ID", "type": "text", "required": True,
     "description": "Application (client) ID of the Entra ID app registration."},
    {"name": "client_secret", "title": "Client Secret", "type": "password", "required": True,
     "description": "Client secret of the app registration (Certificates & secrets)."},
    {"name": "verify_ssl", "title": "Verify SSL", "type": "checkbox", "required": False, "value": True,
     "description": "Specifies whether SSL certificates are to be verified."},
    {"name": "timeout", "title": "Timeout (seconds)", "type": "integer", "required": False, "value": 60,
     "description": "Timeout for each Graph request."},
]

SERVICE = ["microsoftDefenderForOffice365", "microsoftDefenderForEndpoint", "microsoftDefenderForIdentity",
           "microsoftDefenderForCloudApps", "microsoftDefenderForCloud", "microsoftDefenderForIoT"]
STATUS = ["New", "In Progress", "Resolved"]
SEVERITY = ["Unknown", "Informational", "Low", "Medium", "High"]
CLASSIFICATION = ["Unknown", "True Positive", "False Positive", "Informational, expected activity"]
DETERMINATION = ["Multi Staged Attack", "Malicious User Activity", "Compromised Account", "Malware", "Phishing",
                 "Unwanted Software", "Other", "Security Testing", "Line Of Business Application",
                 "Confirmed Activity", "Not Malicious", "Not Enough Data To Validate", "Unknown", "Apt",
                 "Security Personnel", "Unknown Future Value"]

P_ALERT = {"title": "Alert", "type": "select", "name": "alert_id", "required": True,
           "apiOperation": "list_alert_choices",
           "description": "Alert, picked by title from the tenant's recent alerts. The stored value is 'title [alert id]'; a bare id also works."}
PAYLOAD = {"title": "Payload (JSON)", "type": "text", "name": "payload", "required": False,
           "description": "JSON body for POST or PATCH."}
DETERMINATION_FIELD = {"title": "Determination", "type": "select", "name": "determination", "required": False,
                       "options": DETERMINATION, "description": "Why the alert was classified (shown for a classified alert)."}

OPS = [
    ("list_alerts", "List Alerts",
     "List security alerts from Microsoft Defender XDR (alerts_v2), filtered by service, status, severity, "
     "classification, determination, creation time or OData. Defender for Office 365 alerts use the service filter.",
     "investigation",
     [{"title": "Service Source", "type": "select", "name": "service_source", "required": False, "options": SERVICE,
       "description": "Only alerts from this Defender service. Office 365 alerts: microsoftDefenderForOffice365."},
      {"title": "Status", "type": "select", "name": "status", "required": False, "options": STATUS,
       "description": "Only alerts in this status."},
      {"title": "Severity", "type": "select", "name": "severity", "required": False, "options": SEVERITY,
       "description": "Only alerts of this severity."},
      {"title": "Classification", "type": "select", "name": "classification", "required": False, "options": CLASSIFICATION,
       "description": "Only alerts with this classification."},
      {"title": "Determination", "type": "select", "name": "determination", "required": False, "options": DETERMINATION,
       "description": "Only alerts with this determination."},
      {"title": "Created After", "type": "datetime", "name": "created_after", "required": False,
       "description": "Only alerts created at or after this UTC time (ISO 8601)."},
      {"title": "OData Filter", "type": "text", "name": "odata_filter", "required": False,
       "description": "Extra OData $filter clause, ANDed with the other filters."},
      {"title": "Limit", "type": "integer", "name": "top", "required": False,
       "description": "Maximum alerts to return (1 to 1000, default 50). Pages are followed up to this count."}],
     {"count": "integer", "items": "array of alerts"}),
    ("get_alert", "Get Alert", "Read one alert by its id.", "investigation", [P_ALERT],
     {"id": "string", "title": "string", "status": "string", "severity": "string", "serviceSource": "string"}),
    ("update_alert", "Update Alert",
     "Update an alert's status, classification, determination or assignee (at least one). Returns the alert after the update.",
     "remediation", [P_ALERT,
                     {"title": "Status", "type": "select", "name": "status", "required": False, "options": STATUS,
                      "description": "New status."},
                     {"title": "Classification", "type": "select", "name": "classification", "required": False,
                      "options": CLASSIFICATION, "description": "New classification.",
                      "onchange": {c: [DETERMINATION_FIELD] for c in CLASSIFICATION if c != "Unknown"}},
                     {"title": "Assigned To", "type": "text", "name": "assigned_to", "required": False,
                      "description": "Owner (user principal name)."}],
     {"id": "string", "status": "string", "classification": "string", "determination": "string", "assignedTo": "string"}),
    ("execute_api_request", "Execute Graph Request",
     "Call any Microsoft Graph v1.0 endpoint with the connector's own auth (pass-through). Graph errors come back "
     "as data (status_code, body); other hosts are refused.", "investigation", [
         dict({"title": "Method", "type": "select", "name": "method", "required": True, "options": ["GET", "POST", "PATCH"],
               "description": "HTTP method.", "onchange": {"GET": [], "POST": [PAYLOAD], "PATCH": [PAYLOAD]}}),
         {"title": "Endpoint", "type": "text", "name": "endpoint", "required": True,
          "description": "Path under /v1.0, for example /security/alerts_v2. Full Graph URLs are accepted."},
         {"title": "Query Parameters (JSON)", "type": "text", "name": "query_params", "required": False,
          "description": "JSON object of query parameters."}],
     {"status_code": "integer", "ok": "boolean", "body": "object or string"}),
    ("health_check", "Health Check", "Acquire a Graph token and read one alert.", "investigation", [],
     {"status": "string", "count": "integer"}),
    ("list_alert_choices", "List Alert Choices",
     "Dropdown source for the Alert picker: up to 100 recent alerts as 'title [alert id]' strings.",
     "investigation", [], {"items": "array of strings"}),
]
HIDDEN = {"list_alert_choices"}  # populates the Alert dropdown; kept off the playbook palette


def _schema(props):
    return {"type": "object", "properties": {k: {"description": v} for k, v in props.items()}}


def build():
    info = json.loads((ROOT / "reference" / "stock-1.0.0" / "info.json").read_text())
    info["name"] = NAME
    info["label"] = "Microsoft Defender for Office 365 v2"
    info["version"] = VERSION
    info["publisher"] = "Fortinet"
    info["category"] = "Email Security"
    info["description"] = (
        "Microsoft Defender for Office 365 alerts through Microsoft Graph (security alerts_v2): list alerts "
        "filtered by service, status, severity, classification, determination or time; read one alert; update "
        "its status, classification, determination or owner; and a pass-through for any Graph call. "
        "Application-only (client credentials): the app needs SecurityAlert.Read.All (SecurityAlert.ReadWrite.All to "
        "update) with admin consent. Replaces the 1.1.0 connector, which had no typed contract and no pass-through.")
    info["operations"] = []
    for name, title, desc, category, params, outs in OPS:
        info["operations"].append({
            "operation": name, "title": title, "description": desc, "enabled": True,
            "annotation": name, "category": category, "parameters": params,
            "output_schema": _schema(outs)})
        if name in HIDDEN:
            info["operations"][-1]["visible"] = False
    info["configuration"] = {"fields": CFG}
    info["ingestion_supported"] = True
    info["ingestion_modes"] = ["scheduled"]
    info.pop("help_online", None)
    (ROOT / "info.json").write_text(json.dumps(info, indent=2) + "\n")
    print("info.json:", len(info["operations"]), "operations")


if __name__ == "__main__":
    build()
