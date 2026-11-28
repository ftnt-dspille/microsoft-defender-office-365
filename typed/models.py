"""Pydantic contracts for every operation: an input model (validated before any network call) and an output
model (the shape the connector returns, checked by the tests and by the playbook mock_result checks).

Enumerations accept the labels the 1.x connector used ("In Progress", "True Positive", ...) and the Graph
values ("inProgress", "truePositive", ...); both are sent to Graph as the Graph value.
Output models allow extra keys, so a field added by Graph later does not break a playbook.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, RootModel, field_validator, model_validator

ID_RE = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$"  # alert ids such as "da7a...-4bd5-...-1"

STATUS = {"New": "new", "In Progress": "inProgress", "Resolved": "resolved",
          "new": "new", "inProgress": "inProgress", "resolved": "resolved"}
SEVERITY = {"Unknown": "unknown", "Informational": "informational", "Low": "low", "Medium": "medium",
            "High": "high", "unknown": "unknown", "informational": "informational", "low": "low",
            "medium": "medium", "high": "high"}
CLASSIFICATION = {"Unknown": "unknown", "True Positive": "truePositive", "False Positive": "falsePositive",
                  "Informational, expected activity": "informationalExpectedActivity",
                  "unknown": "unknown", "truePositive": "truePositive", "falsePositive": "falsePositive",
                  "informationalExpectedActivity": "informationalExpectedActivity"}
DETERMINATION = {
    "Multi Staged Attack": "multiStagedAttack", "Malicious User Activity": "maliciousUserActivity",
    "Compromised Account": "compromisedAccount", "Malware": "malware", "Phishing": "phishing",
    "Unwanted Software": "unwantedSoftware", "Other": "other", "Security Testing": "securityTesting",
    "Line Of Business Application": "lineOfBusinessApplication", "Confirmed Activity": "confirmedActivity",
    "Not Malicious": "notMalicious", "Not Enough Data To Validate": "notEnoughDataToValidate",
    "Unknown": "unknown", "Apt": "apt", "Security Personnel": "securityPersonnel",
    "Unknown Future Value": "unknownFutureValue",
    "multiStagedAttack": "multiStagedAttack", "maliciousUserActivity": "maliciousUserActivity",
    "compromisedAccount": "compromisedAccount", "malware": "malware", "phishing": "phishing",
    "unwantedSoftware": "unwantedSoftware", "other": "other", "securityTesting": "securityTesting",
    "lineOfBusinessApplication": "lineOfBusinessApplication", "confirmedActivity": "confirmedActivity",
    "notMalicious": "notMalicious", "notEnoughDataToValidate": "notEnoughDataToValidate",
    "apt": "apt", "securityPersonnel": "securityPersonnel", "unknownFutureValue": "unknownFutureValue",
}
SERVICE_SOURCE = Literal["microsoftDefenderForEndpoint", "microsoftDefenderForOffice365",
                         "microsoftDefenderForIdentity", "microsoftDefenderForCloudApps",
                         "microsoftDefenderForCloud", "microsoftDefenderForIoT"]


def _enum(table: dict, label: str, field: str) -> str:
    if label in table:
        return table[label]
    raise ValueError("{0} must be one of {1}".format(field, sorted(set(table.values()))))


def _utc_iso(value: Any) -> Any:
    if value is None or value == "":
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as error:
        raise ValueError("created_after must be an ISO 8601 timestamp: {0}".format(error))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Out(BaseModel):
    model_config = ConfigDict(extra="allow")


# ----------------------------------------------------------------- inputs

class ListAlertsIn(_In):
    service_source: Optional[SERVICE_SOURCE] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    classification: Optional[str] = None
    determination: Optional[str] = None
    created_after: Optional[str] = None
    odata_filter: Optional[str] = Field(default=None, max_length=2000)
    top: Optional[int] = Field(default=None, ge=1, le=1000)

    @field_validator("status")
    @classmethod
    def check_status(cls, v):
        return None if v is None else _enum(STATUS, v, "status")

    @field_validator("severity")
    @classmethod
    def check_severity(cls, v):
        return None if v is None else _enum(SEVERITY, v, "severity")

    @field_validator("classification")
    @classmethod
    def check_classification(cls, v):
        return None if v is None else _enum(CLASSIFICATION, v, "classification")

    @field_validator("determination")
    @classmethod
    def check_determination(cls, v):
        return None if v is None else _enum(DETERMINATION, v, "determination")

    @field_validator("created_after", mode="before")
    @classmethod
    def check_created_after(cls, v):
        return _utc_iso(v)


class AlertIdIn(_In):
    alert_id: str = Field(pattern=ID_RE)


class UpdateAlertIn(_In):
    alert_id: str = Field(pattern=ID_RE)
    status: Optional[str] = None
    classification: Optional[str] = None
    determination: Optional[str] = None
    assigned_to: Optional[str] = Field(default=None, max_length=256)

    @field_validator("status")
    @classmethod
    def check_status(cls, v):
        return None if v is None else _enum(STATUS, v, "status")

    @field_validator("classification")
    @classmethod
    def check_classification(cls, v):
        return None if v is None else _enum(CLASSIFICATION, v, "classification")

    @field_validator("determination")
    @classmethod
    def check_determination(cls, v):
        return None if v is None else _enum(DETERMINATION, v, "determination")

    @model_validator(mode="after")
    def at_least_one_change(self):
        if not any([self.status, self.classification, self.determination, self.assigned_to]):
            raise ValueError("give at least one of status, classification, determination or assigned_to")
        return self


class ExecuteApiRequestIn(_In):
    method: Literal["GET", "POST", "PATCH"]
    endpoint: str = Field(min_length=1, max_length=2048)
    query_params: Optional[str | dict] = None
    payload: Optional[str | dict | list] = None


class HealthCheckIn(_In):
    pass


class NoInputIn(_In):
    """Dropdown sources take no parameters."""


# ----------------------------------------------------------------- outputs

class Alert(_Out):
    id: Optional[str] = None
    providerAlertId: Optional[str] = None
    incidentId: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    classification: Optional[str] = None
    determination: Optional[str] = None
    serviceSource: Optional[str] = None
    detectionSource: Optional[str] = None
    productName: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    category: Optional[str] = None
    assignedTo: Optional[str] = None
    createdDateTime: Optional[str] = None
    lastUpdateDateTime: Optional[str] = None
    resolvedDateTime: Optional[str] = None
    firstActivityDateTime: Optional[str] = None
    lastActivityDateTime: Optional[str] = None
    alertWebUrl: Optional[str] = None
    incidentWebUrl: Optional[str] = None
    mitreTechniques: list[Any] = []
    evidence: list[Any] = []


class AlertList(_Out):
    count: int
    items: list[Alert]


class ApiResponseOutput(_Out):
    status_code: int
    ok: bool
    body: Any


class HealthOutput(_Out):
    status: Literal["ok"]
    count: int


class StringList(RootModel[list[str]]):
    """A dropdown source's answer: a plain list of strings."""


# ----------------------------------------------------------------- registry

INPUT_MODELS = {
    "list_alerts": ListAlertsIn,
    "get_alert": AlertIdIn,
    "update_alert": UpdateAlertIn,
    "execute_api_request": ExecuteApiRequestIn,
    "health_check": HealthCheckIn,
    "list_alert_choices": NoInputIn,
}

OPERATION_MODELS = {
    "list_alerts": AlertList,
    "get_alert": Alert,
    "update_alert": Alert,
    "execute_api_request": ApiResponseOutput,
    "health_check": HealthOutput,
    "list_alert_choices": StringList,
}
