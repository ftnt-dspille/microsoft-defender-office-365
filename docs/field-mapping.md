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
| `sourceId` | `mdo-` ~ `id` | natural upsert key with an explicit `mdo-` prefix (collision-proof across sources) |
| `source` | connector label | "Microsoft Defender for Office 365 v2" |
| `severity` | `severity` | resolveRange picklist map: `informational→Low, low→Low, medium→Medium, high→High`; unmapped → Medium. The seeded admin-submission alerts are informational and land Low |
| `description` | composed | alert id, vendor `status`, `serviceSource` |
| `sourcedata` | full alert JSON | the complete vendor payload |
| `state` | (none) | create-only `New` (AlertState); never reset on update |
| `status` | (none) | create-only `Open`. **Vendor `status` is NOT mapped**: see decisions |
| `type` | (none) | **NOT mapped**: lands on the platform default "Other / Unknown". See decisions |

## Unmapped vendor fields (all preserved in `sourcedata`)

- **Email-specific** (the MDO value-add): `subject`, `p1Sender`/`p2Sender`, `recipientEmailAddress`, `senderIp`, `deliveryAction`, `deliveryLocation`, `antiSpamDirection`, `attachmentsCount`, `urlCount`, `urls[]`, `threats[]`, `threatDetectionMethods[]`, `internetMessageId`, `networkMessageId`, `language`, `receivedDateTime`
- **Vendor lifecycle**: `status` (resolved / inProgress seen), `classification` (None), `determination`, `remediationStatus`, `remediationStatusDetails`, `resolvedDateTime`, `assignedTo`, `comments[]`
- **Entities / evidence**: `userAccount` (`accountName`, `userPrincipalName`, `userSid`, `azureAdUserId`), `ipAddress`, `countryLetterCode`, `roles[]`, `detailedRoles[]`, `primaryAddress`, `upn`
- **ATT&CK / classification**: `category` (InitialAccess), `categories[]`, `mitreTechniques[]`, `verdict`, `threatDisplayName`, `threatFamilyName`
- **Navigation / metadata**: `alertWebUrl`, `incidentId`, `incidentWebUrl`, `serviceSource`, `detectionSource`, `detectorId`, `providerAlertId`, `tenantId`, `systemTags[]`, `tags[]`, `customDetails`, `additionalData`
- **Timing**: `createdDateTime`, `firstActivityDateTime`, `lastActivityDateTime`, `lastUpdateDateTime`

The alerts module on this schema has no columns for any of these; they ride in
`sourcedata` verbatim.

## Decisions pending

1. **`type`**: `category` = InitialAccess on the stored alerts. MDO alerts are
   email security alerts, so a static `Phishing`-leaning mapping (or
   InitialAccess → Other / Unknown) is the decision to make.
2. **`status`**: vendor status moves (resolved / inProgress) while the SOAR copy
   stays Open: same trade-off as the other Graph sources.
