# Test, seed and live targets for microsoft-defender-office-365-v2.
#   make test                                  offline pytest with a coverage gate (no tenant)
#   make seed INSTANCE=<alias>                 idempotent: resolves the analyst and one resolved alert
#   make live INSTANCE=<alias>                 live run on one box (instance is required)
# Credentials for the lab app load from an envrun file (never printed):
#   make live INSTANCE=<alias> LIVE_ENV=~/path/to/.env.m365
# Data Ingestion Wizard (scheduled): the collection is generated, compiled, set up disabled, and proven live.
#   make ingestion-spec                        regenerate playbooks/ingestion.yaml (needs the framework; see README)
#   make ingestion-setup INSTANCE=<alias>      idempotent: the wizard, schedule disabled
#   make ingestion INSTANCE=<alias>            live C1 to C4 (never enables the schedule)
# Setup: see README "Setting up a test environment".

VENV ?= .venv
PY ?= python3
PYTHON := $(VENV)/bin/python
PYFSR ?= pyfsr
COV_MIN ?= 80
DEFENDER_PROTECTED_PREFIXES ?= bob
INSTANCE ?=
LIVE_ENV ?=

ENVRUN := $(if $(LIVE_ENV),envrun $(LIVE_ENV) --,)

FSR_FW_PY ?= $(HOME)/PycharmProjects/fsr-playbook-framework/.venv/bin/python
FSR_FW_SRC ?=
PYFSR_SRC ?=

.PHONY: setup test seed seed-alert live warm ingestion-spec ingestion-setup ingestion

setup: $(VENV)/.installed

$(VENV)/.installed: requirements.txt
	$(PY) -m venv $(VENV)
	$(VENV)/bin/pip install -q -r requirements.txt pytest pytest-cov pydantic pyyaml jinja2 $(PYFSR)
	@touch $@

test: setup
	$(PYTHON) -m pytest -q tests --cov --cov-config=.coveragerc --cov-report=term --cov-fail-under=$(COV_MIN)

seed: setup
	@test -n "$(INSTANCE)" || { echo "usage: make seed INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) env PYFSR_INSTANCE=$(INSTANCE) DEFENDER_PROTECTED_PREFIXES="$(DEFENDER_PROTECTED_PREFIXES)" $(PYTHON) tools/seed_defender.py --instance $(INSTANCE)

# Seeds the tenant data the ingestion proof needs when the tenant generates none on its own:
# submits the newest lab message as phishing through the connector and (poll) waits for the
# MDO alert it should raise. Needs ThreatSubmission.ReadWrite.All on the app (lab grant script).
seed-alert: setup
	@test -n "$(INSTANCE)" -a -n "$(MODE)" || { echo "usage: make seed-alert INSTANCE=<pyfsr-alias> MODE=submit|poll" >&2; exit 2; }
	$(ENVRUN) $(PYTHON) tools/seed_mdo_alert.py $(MODE) --instance $(INSTANCE)

live: setup
	@test -n "$(INSTANCE)" || { echo "usage: make live INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) $(PYTHON) -m pyfsr.connector_live --instance $(INSTANCE)

ingestion-spec:
	@test -n "$(FSR_FW_SRC)" -a -n "$(PYFSR_SRC)" || { echo "usage: make ingestion-spec FSR_FW_SRC=<fsr-playbook-framework checkout> PYFSR_SRC=<pyfsr src>" >&2; exit 2; }
	PYTHONPATH=$(FSR_FW_SRC):$(PYFSR_SRC) $(FSR_FW_PY) playbooks/ingestion_spec.py

ingestion-setup: setup
	@test -n "$(INSTANCE)" || { echo "usage: make ingestion-setup INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) env PYFSR_INSTANCE=$(INSTANCE) $(PYTHON) tools/ingestion_setup.py

ingestion: setup
	@test -n "$(INSTANCE)" || { echo "usage: make ingestion INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) env PYFSR_INSTANCE=$(INSTANCE) $(PYTHON) tools/live_ingestion.py $(LIVE_FLAGS)
