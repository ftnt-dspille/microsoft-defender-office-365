---
title: 'Field mapping: defender-office-365 ingestion to SOAR alerts'
category: connectors
status: reference
source: hand-written
topics:
- field-mapping
- ingestion
- data-ingestion
- alerts
- defender-office-365
summary: 'What the defender-office-365 ingestion playbook maps into the FortiSOAR
  alerts module: mapped fields with the approved type/status maps and sourceId prefixes,
  the full unmapped vendor-field inventory preserved in sourcedata, and the mapping
  decisions.'
---

# Field mapping: Microsoft Defender for Office 365 v2 → SOAR alerts

What the data-ingestion playbook maps from MDO alerts (Graph `alerts_v2` filtered
to `serviceSource eq microsoftDefenderForOffice365`, via the connector's
`list_alerts`) into the FortiSOAR `alerts` module, what it deliberately does not
map, and where everything else lives. Evidence basis: every alert's stored
`sourcedata` on a live 8.0.1 appliance (3 alerts, 76 distinct keys); the ingestion
spec is `playbooks/ingestion_spec.py` (the Fetch step is swapped to the connector
operation by `connector_fetch()`; Create Record is untouched template output).

## Mapped fields

| SOAR field | Vendor source | Notes |
|---|---|---|
| `name` | `title` | truncated to 250 chars; "Untitled alert" when absent |
| `sourceId` | `mdo-` ~ `id` | natural upsert key with an explicit `mdo-` prefix (collision-proof across sources), now the template's first-class `source_id_prefix` field rather than an `extra_fields` override |
| `source` | connector label | "Microsoft Defender for Office 365 v2" |
| `severity` | `severity` | resolveRange picklist map: `informational→Low, low→Low, medium→Medium, high→High`; unmapped → Medium. The seeded admin-submission alerts are informational and land Low |
| `description` | composed | alert id, vendor `status`, `serviceSource` |
| `sourcedata` | full alert JSON | the complete vendor payload |
| `state` | (none) | create-only `New` (AlertState); never reset on update |
| `status` | `status` | resolveRange picklist map: `inProgress→Investigating, resolved→Closed`; unmapped values (`new`) → Open. In `__fieldsToUpdate`, so every re-pull refreshes it |
| `type` | `category` | resolveRange picklist map: `malware→Malware`; everything else (MDO alerts are email-security alerts and the seen value is `InitialAccess`) → "Suspicious Email" |

## Unmapped vendor fields (all preserved in `sourcedata`)

- **Email-specific** (the MDO value-add): `subject`, `p1Sender`/`p2Sender`, `recipientEmailAddress`, `senderIp`, `deliveryAction`, `deliveryLocation`, `antiSpamDirection`, `attachmentsCount`, `urlCount`, `urls[]`, `threats[]`, `threatDetectionMethods[]`, `internetMessageId`, `networkMessageId`, `language`, `receivedDateTime`
- **Vendor lifecycle**: `classification` (None), `determination`, `remediationStatus`, `remediationStatusDetails`, `resolvedDateTime`, `assignedTo`, `comments[]`. `status` is mapped (see above); the rest stay here
- **Entities / evidence**: `userAccount` (`accountName`, `userPrincipalName`, `userSid`, `azureAdUserId`), `ipAddress`, `countryLetterCode`, `roles[]`, `detailedRoles[]`, `primaryAddress`, `upn`
- **ATT&CK / classification**: `category` (InitialAccess), `categories[]`, `mitreTechniques[]`, `verdict`, `threatDisplayName`, `threatFamilyName`
- **Navigation / metadata**: `alertWebUrl`, `incidentId`, `incidentWebUrl`, `serviceSource`, `detectionSource`, `detectorId`, `providerAlertId`, `tenantId`, `systemTags[]`, `tags[]`, `customDetails`, `additionalData`
- **Timing**: `createdDateTime`, `firstActivityDateTime`, `lastActivityDateTime`, `lastUpdateDateTime`

The alerts module on this schema has no columns for any of these; they ride in
`sourcedata` verbatim.

## Mapping decisions (approved 2026-12-03)

1. **`type`** maps from `category`: `Malware` → the `Malware` AlertType item;
   everything else → `Suspicious Email`, the honest type for an email-security
   source (the seen value is `InitialAccess`, a MITRE stage name). Implemented as
   `type_field="category"` + `type_map` with the `Suspicious Email` default;
   `type` is in `__fieldsToUpdate`, so re-pulls refresh it.
2. **`status`** follows the vendor alert lifecycle (`resolved` / `inProgress` /
   `new` seen): `inProgress→Investigating`, `resolved→Closed`, `new→Open`
   (the unmapped fallback), refreshed on every re-pull. Analyst `state` stays
   create-only, so triage is never reset. Implemented as `status_field="status"`
   + `status_map`.
3. **`sourceId` prefix**: `mdo-` unchanged in value; its implementation moves from
   the `extra_fields` workaround to the template's first-class
   `source_id_prefix` spec field.
