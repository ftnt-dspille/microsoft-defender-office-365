"""Copyright start
  Copyright (C) 2008 - 2023 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end"""
# -----------------------------------------
# Microsoft Defender for Office 365
# -----------------------------------------

API_VERSION = "v1.0"

URL = "/security/alerts_v2/"

status_mapping_dict = {
    "Unknown Future Value": "unknownFutureValue",
    "New": "new",
    "In Progress": "inProgress",
    "Resolved": "resolved"
}

severity_mapping_dict = {
    "Unknown": "unknown",
    "Informational": "informational",
    "Low": "low",
    "Medium": "medium",
    "High": "high",
    "Unknown Future Value": "unknownFutureValue"
}

classification_mapping_dict = {
    "Unknown": "unknown",
    "True Positive": "truePositive",
    "False Positive": "falsePositive",
    'Informational, expected activity': 'informationalExpectedActivity',
    "Unknown Future Value": "unknownFutureValue"
}

determination_mapping_dict = {
    'Multi Staged Attack': 'multiStagedAttack',
    'Malicious User Activity': 'maliciousUserActivity',
    'Compromised Account': 'compromisedAccount',
    'Malware': 'malware',
    'Phishing': 'phishing',
    'Unwanted Software': 'unwantedSoftware',
    'Other': 'other',
    'Security Testing': 'securityTesting',
    'Line Of Business Application': 'lineOfBusinessApplication',
    'Confirmed Activity': 'confirmedActivity',
    'Not Malicious': 'notMalicious',
    'Not Enough Data To Validate': 'notEnoughDataToValidate',
    'Unknown': 'unknown',
    'Apt': 'apt',
    'Security Personnel': 'securityPersonnel',
    'Unknown Future Value': 'unknownFutureValue'
}


