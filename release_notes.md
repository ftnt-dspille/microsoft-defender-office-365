# microsoft-defender-office-365-v2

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
