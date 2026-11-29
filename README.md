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
- `tests/` runs offline against a loopback fake of Graph (`make test`, or `python -m pytest tests` from a venv with
  requests, pydantic, pyyaml and pytest).
- `tools/capture_office365.py` captures live responses through an installed copy of the connector on a FortiSOAR box
  (`capture`) and checks the fixtures for real tenant strings (`sanitize-check`).
- `tools/seed_defender.py` resolves the seed values for the live run into `scratch/seed.json` (see Make targets).
- `tools/live_sweep.py` holds the two live steps the shared harness cannot run: `mail` (test mail to a lab mailbox,
  then a poll for an Office alert) and `triage` (the triage playbook, branch chosen by the newest alert's severity).
  Both write a local log under `scratch/` only.
- `live.yaml` is the shared-harness spec: operations, the `none` playbook branch, and what is not live-testable.
  `docs/live-record.json` is written by the harness (no timestamps, box names or primary keys).
- `playbooks/playbooks.yaml` is the source; `python3 playbooks/build.py` compiles `playbooks.json`.
- `scripts/package.sh` builds the `.tgz` bundle.
- `reference/stock-1.0.0/` is the 1.1.0 connector, read-only, for comparison.

## Make targets

- `make test`: offline suite with the coverage gate (`COV_MIN`, default 80). No tenant call.
- `make seed INSTANCE=<alias> LIVE_ENV=<envrun file>`: resolves the analyst (the lab test user, from the environment)
  and one resolved alert into `scratch/seed.json` (gitignored). It only reads. `DEFENDER_PROTECTED_PREFIXES` (set in
  the envrun file) lists the protected account prefixes; the seed refuses to run without it and refuses an analyst
  that matches one.
- `make live INSTANCE=<alias> LIVE_ENV=<envrun file>`: runs `live.yaml` through `pyfsr.connector_live`. The run
  installs nothing when the box already serves the repo version; it never replaces a connector. It deploys the
  playbook collection (dry run, then `prune=False`) and runs the `none` branch.
- `make setup PYFSR=<pyfsr source>` installs the venv. The live harness needs a pyfsr that has
  `pyfsr.connector_live`; the default `pyfsr` from the index may be older.

The classification change in `live.yaml` is restored by the next operation, which writes back the value the seed
read. The restore runs even when the change fails.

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
   The live spec uses a configuration named `M365 Lab`.
5. Seed alerts. `tools/live_sweep.py mail` sends the standard EICAR and GTUBE test messages to a lab mailbox
   (`scratch/live-params/` holds the mailbox names; `LIVE_PARAMS` overrides the path). Defender for Office 365
   flags them, so the alerts can be read back. The lab tenant held no Office alert at the last run.
6. Offline tests: `make test`. No network is used.
7. Live runs: `make seed` then `make live` (see Make targets). `make live` records the result in
   `docs/live-record.json`. `tools/live_sweep.py triage` runs the acknowledge or log branch when an Office alert exists.
8. The playbook compile reads a warmed catalog copy, `.cache/fsr_reference.db` (gitignored). Build it from the box with
   `fsrpb warmup --db .cache/fsr_reference.db --label <alias>` (see `fsrpb warmup --help`).
9. Known limits. Six operations and an expected 404 ran live, and the `none` branch finished live. The acknowledge and
   log branches were not proven: EICAR and GTUBE test mail did not produce an Office alert in the lab, so those branches
   have no live run. Do not ship them as proven. The live harness checks each call's status, not its output, so
   the output checks of the earlier sweep (classification read-back, alert id match) are not repeated by `make live`.
