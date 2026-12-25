---
title: "Microsoft Defender for Office 365 v2: evidence"
weight: 1
---

The Defender for Office 365 connector ingests alerts with the mapped `Suspicious
Email` type. The office alert triage playbook reads them. The playbook run on
this page used a mock Microsoft service, not a real tenant.

The connector's Configurations tab with the lab configuration selected.

<!-- step: ev01-01-configuration -->
![dfo-01-configuration](dfo-01-configuration.png?height=600px)

The Data Ingestion row with the wizard link and the schedule state.

<!-- step: ev01-02-ingestion -->
![dfo-02-ingestion](dfo-02-ingestion.png?height=600px)

One Defender for Office 365 alert with the mapped `Suspicious Email` type and
its vendor-following status.

<!-- step: ev01-03-ingested-alert -->
![dfo-03-ingested-alert](dfo-03-ingested-alert.png?height=600px)

The Defender O365 - Office alert triage run, FINISHED, against a mock Microsoft
service. The top alert was logged for review.

<!-- step: ev01-04-usecase-run -->
![dfo-04-usecase-run](dfo-04-usecase-run.png?height=600px)

The OUTPUT pane of the Find Office Alerts step, the response from the mock
service.

<!-- step: ev01-05-step-output -->
![dfo-05-step-output](dfo-05-step-output.png?height=600px)
