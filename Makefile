# Test, seed and live targets for azure-firewall-v2.
#   make test                                  offline pytest with a coverage gate (no Azure call)
#   make seed                                  creates the billable lab objects (policy, IP group, rule group, public IPs,
#                                              Basic firewall, about 10 minutes) and writes the names to scratch/seed.json.
#                                              Needs AZ_RESOURCE_GROUP, AZ_FIREWALL_MGMT_PREFIX and the other AZ_* names
#                                              (see tools/seed_firewall.py); the signed-in az CLI needs Network Contributor.
#   make teardown                              deletes the firewall, both public IPs, the policy and the IP group, and
#                                              clears the firewall names from scratch/seed.json. Run after a live window.
#   make live INSTANCE=<alias>                 live run on one box (instance is required)
#   make warm INSTANCE=<alias>                 warms the reference catalog copy the playbook compile reads
# Credentials stay in the box's configuration; an envrun file (LIVE_ENV) can carry the seed inputs.
#   make live INSTANCE=<alias> LIVE_ENV=~/path/to/.env.m365
#   PYFSR="-e /path/to/pyfsr" points the venv at a local pyfsr build that has the live harness.
# Setup: see README "Setting up a test environment".

VENV ?= .venv
PY ?= python3
PYTHON := $(VENV)/bin/python
PYFSR ?= pyfsr
COV_MIN ?= 80
INSTANCE ?=
LIVE_ENV ?=

ENVRUN := $(if $(LIVE_ENV),envrun $(LIVE_ENV) --,)

.PHONY: setup test seed teardown live warm

setup: $(VENV)/.installed

$(VENV)/.installed: requirements.txt
	$(PY) -m venv $(VENV)
	$(VENV)/bin/pip install -q -r requirements.txt pytest pytest-cov $(PYFSR)
	@touch $@

test: setup
	$(PYTHON) -m pytest -q tests --cov=. --cov-config=.coveragerc --cov-report=term --cov-fail-under=$(COV_MIN)

seed: setup
	$(ENVRUN) $(PYTHON) tools/seed_firewall.py prepare
	$(ENVRUN) $(PYTHON) tools/seed_firewall.py firewall

teardown: setup
	$(ENVRUN) $(PYTHON) tools/seed_firewall.py teardown

live: setup
	@test -n "$(INSTANCE)" || { echo "usage: make live INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	$(ENVRUN) $(PYTHON) -m pyfsr.connector_live --instance $(INSTANCE)

warm: setup
	@test -n "$(INSTANCE)" || { echo "usage: make warm INSTANCE=<pyfsr-alias>" >&2; exit 2; }
	mkdir -p .cache
	PYFSR_INSTANCE=$(INSTANCE) fsrpb warmup --db .cache/fsr_reference.db --label $(INSTANCE)
