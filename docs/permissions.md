# Permissions per operation: Microsoft Defender for Office 365 v2

Each row is derived from the requests this operation makes (recorded against a real tenant, see `tests/mockpack`) matched to Microsoft's published endpoint-to-permission map. Admin consent is required for application permissions.

| Operation | Calls | Application permission (client credentials) | Delegated permission |
|---|---|---|---|
| List Alerts (`list_alerts`) | `GET /security/alerts_v2` | Application roles named by Microsoft in the recorded 403: SecurityAlert.Read.All, SecurityAlert.ReadWrite.All, SecurityIncident.Read.All, SecurityIncident.ReadWrite.All | n/a |
| Get Alert (`get_alert`) | `GET /security/alerts_v2/66e63e8f-13cc-59fe-be2d-4bfc8c8ad888_1` | Application roles named by Microsoft in the recorded 403: SecurityAlert.Read.All, SecurityAlert.ReadWrite.All, SecurityIncident.Read.All, SecurityIncident.ReadWrite.All | n/a |
| Update Alert (`update_alert`) | `PATCH /security/alerts_v2/66e63e8f-13cc-59fe-be2d-4bfc8c8ad888_1`<br>`GET /security/alerts_v2/66e63e8f-13cc-59fe-be2d-4bfc8c8ad888_1` | Application roles named by Microsoft in the recorded 403: SecurityAlert.ReadWrite.All, SecurityIncident.ReadWrite.All | n/a |
| Execute Graph Request (`execute_api_request`) | `GET /security/alerts_v2` | Application roles named by Microsoft in the recorded 403: SecurityAlert.Read.All, SecurityAlert.ReadWrite.All, SecurityIncident.Read.All, SecurityIncident.ReadWrite.All | n/a |
| Health Check (`health_check`) | `GET /security/alerts_v2` | Application roles named by Microsoft in the recorded 403: SecurityAlert.Read.All, SecurityAlert.ReadWrite.All, SecurityIncident.Read.All, SecurityIncident.ReadWrite.All | n/a |
| List Alert Choices (`list_alert_choices`) | `GET /security/alerts_v2` | Application roles named by Microsoft in the recorded 403: SecurityAlert.Read.All, SecurityAlert.ReadWrite.All, SecurityIncident.Read.All, SecurityIncident.ReadWrite.All | n/a |

Bold permissions are the least privileged Microsoft lists for that call; any other permission listed beside it also works. Grant the narrowest set for the operations you use, then give admin consent.
