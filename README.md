# Microsoft Defender for Office 365 v2

FortiSOAR connector for Microsoft Defender for Office 365 alerts, through Microsoft Graph security alerts_v2.
Application-only (client credentials).

## Operations

| Operation | What it does |
|---|---|
| List Alerts | `/security/alerts_v2`, filtered by service, status, severity, classification, determination, creation time or OData; pages followed up to the limit |
| Get Alert | one alert by id |
| Update Alert | PATCH status, classification, determination and owner; returns the alert after the update |
| Execute Graph Request | any Graph v1.0 endpoint (GET, POST or PATCH); errors come back as data |
| Health Check | token plus one alert read |
| List Alert Choices | hidden; dropdown source for the Alert field |

## Permissions

`SecurityAlert.Read.All` to read alerts, `SecurityAlert.ReadWrite.All` to update them, with admin consent.
The pass-through needs whatever the endpoint requires (Graph names the missing permission in a 403).

## Development

- `scripts/gen_info.py` generates `info.json` from the operation spec.
- `tests/` runs offline against a loopback fake of Graph (`python -m pytest tests`, from a venv with requests, pydantic,
  pyyaml and pytest).
- `tools/capture_office365.py` captures live responses through an installed copy of the connector on a FortiSOAR box
  (`capture`) and checks the fixtures for real tenant strings (`sanitize-check`).
- `tools/live_runs.py` runs the playbook branches on the box.
- `tools/live_sweep.py` runs every operation (`ops`), the playbook branches (`none`, `mail`, `triage`) and records the
  result in `docs/live-record.json` (sanitised, no timestamps). `mail` sends the EICAR and GTUBE test messages to a lab mailbox.
- `playbooks/playbooks.yaml` is the source; `python3 playbooks/build.py` compiles `playbooks.json`.
- `scripts/package.sh` builds the `.tgz` bundle.
- `reference/stock-1.0.0/` is the 1.1.0 connector, read-only, for comparison.

## Setting up a test environment

1. Tenant and licences. Defender for Office 365 Plan 1 at least. The lab used a Microsoft 365 E5 trial. Turn on
   the Standard preset in the Defender portal (Email & collaboration > Policies & rules > Threat policies >
   Preset security policies, Standard, then "Manage protection settings" and apply to all users). Until it
   is on, the policy buttons stay disabled.
2. Entra ID > App registrations > New registration (single tenant). Certificates & secrets > New client
   secret.
3. API permissions > Microsoft Graph > Application permissions: `SecurityAlert.Read.All` for reads and
   `SecurityAlert.ReadWrite.All` for updates. Grant admin consent.
4. Configure the connector with Tenant ID, Client ID, Client Secret, Verify SSL on, and run Health Check.
5. Seed alerts. `tools/live_sweep.py mail` sends the standard EICAR and GTUBE test messages to a lab mailbox.
   Defender for Office 365 flags them, so the alerts can be read back. `tools/live_runs.py` runs each
   playbook branch on the box.
6. Offline tests: `python3 -m venv .venv`, `.venv/bin/pip install -r requirements.txt pytest pydantic pyyaml`, then
   `.venv/bin/python -m pytest -q tests`. No network is used.
7. Live runs: `tools/live_sweep.py ops` runs every operation at the current version and `tools/live_sweep.py
   branches` runs each playbook branch. Both record results in `docs/live-record.json`.
8. Known limits. All six operations ran live. The acknowledge and log branches were not proven: EICAR and
   GTUBE test mail did not produce an Office alert in the lab, so those branches have no live run. Do not ship
   them as proven.
