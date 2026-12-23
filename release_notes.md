# Release notes

## 2.0.4

- Optional base-URL override fields (leave empty for the real service; set to a mock server for demos and tests). With the fields empty nothing changes.

## 2.0.3

Sample playbooks now cover every operation: 3 per-operation playbooks were added beside the existing use-case playbooks. Each one takes its operation's parameters as typed inputs, makes one connector call and returns a summary. Operations whose fields depend on a type are pinned to their first type in the sample. The sample collection is renamed to "Sample - Microsoft Defender for Office 365 v2 - 2.0.3".

No connector code changed. Verification: offline tests and compile/validate. The generated per-operation playbooks carry no mock_result and are left out of the playbook checks in tests/test_playbooks.py. The new playbooks have not been run against a live box.

# microsoft-defender-office-365-v2

## 2.0.2

- A 403 whose body says the token lacks a permission (e.g. "does not contain valid permissions") now refreshes the access token once and retries, alongside the existing 401 refresh - a token minted before a consent change lacks the new permission until it expires. A 403 without the marker (Authorization_RequestDenied "Insufficient privileges": the app role is absent) is not retried.

## 2.0.1

- Data Ingestion Wizard (scheduled): `ingestion_supported` is true. The collection "Sample - Microsoft Defender for Office 365 v2 Ingestion - 2.0.1" pulls Office alerts with `list_alerts` (service source Defender for Office 365, `lastUpdateDateTime` filter, up to 500 per run) and writes each one as a FortiSOAR alert. The source id is `mdo-` followed by the Graph alert id, so the same alert ingested by the Microsoft Graph API Security v2 connector is a separate record, not an overwrite. The watermark moves only after the alerts are written, and a window of 500 or more alerts fails the run. Status and state are create-only, so triage in FortiSOAR is kept; the description carries the vendor status. The schedule is created disabled.
- No change to the operations, their parameters or their outputs.

## 2.0.0

Replaces the 1.1.0 connector (stock Defender for Office 365, three alert operations).

- Operations: list alerts (filtered by service, status, severity, classification, determination, creation time,
  or OData), get one alert, update an alert (status, classification, determination, owner; returns the alert
  after the update), a pass-through `execute_api_request`, and `health_check`. A hidden `list_alert_choices`
  feeds the Alert dropdown.
- Every operation has a pydantic input model (validated before any network call) and an output model.
- Enumerations accept the 1.x labels ("In Progress", "True Positive") and the Graph values; both are sent as Graph values.
- The Alert field is a dropdown fed by the tenant's recent alerts; a picked "title [id]" value is sent as its id.
  Determination appears only once a classification is chosen. The pass-through payload appears for POST and PATCH only.
- Application-only client credentials against Microsoft Graph; the token cache is keyed by scope; only the Graph
  host is called.
- Errors carry the HTTP status and the Graph error code and message. 401 refreshes the token once; 429 and 503 honour Retry-After.
- Live-verified on 8.0.1 against a tenant with Defender for Office 365 P1. Error mocks: 401 and the 404 of the update
  and the pass-through are live, and the pass-through 403 is live; the rest are labelled synthetic in fixtures/live/errors.
- Use-case playbook: Office alert triage.
