.PHONY: help setup start-ids start-ips stop status logs simulate anomaly dashboard web-dashboard benchmark compare test

SHELL := /usr/bin/env bash
IFACE ?= $(shell ip route show default 2>/dev/null | awk '/default/ {print $$5; exit}')
TARGET ?= 127.0.0.1

help:
	@echo "Linux IDS/IPS Detection System - Available Targets"
	@echo "  make setup            - Install Suricata, tools, Python deps, and deploy rules (sudo)"
	@echo "  make start-ids        - Start Suricata in passive IDS mode (sudo)"
	@echo "  make start-ips        - Start Suricata in inline NFQUEUE IPS mode (sudo)"
	@echo "  make stop             - Stop Suricata and clean IPS firewall rules (sudo)"
	@echo "  make status           - Show service status, rule count, and recent alerts"
	@echo "  make simulate         - Run lab attack simulation suite against TARGET=$(TARGET)"
	@echo "  make anomaly          - Start Python IsolationForest anomaly detector (sudo)"
	@echo "  make dashboard        - Launch live Rich terminal dashboard"
	@echo "  make web-dashboard    - Launch lightweight local web dashboard on :8080"
	@echo "  make compare          - Compare Signature (Suricata) vs Anomaly alerts"
	@echo "  make benchmark        - Run plain vs TLS encrypted traffic benchmark (sudo)"
	@echo "  make test             - Run local Python unit & rule syntax checks"

setup:
	sudo ./scripts/setup_ids.sh --interface "$(IFACE)"

start-ids:
	sudo ./scripts/manage_ids.sh start --mode ids --interface "$(IFACE)"

start-ips:
	sudo ./scripts/manage_ids.sh start --mode ips --interface "$(IFACE)"

stop:
	sudo ./scripts/manage_ids.sh stop

status:
	sudo ./scripts/manage_ids.sh status

simulate:
	sudo ./scripts/simulate_attacks.sh --target "$(TARGET)" --scenario all

anomaly:
	sudo .venv/bin/python ./scripts/anomaly_detector.py --interface "$(IFACE)" --detect

dashboard:
	.venv/bin/python ./scripts/dashboard.py

web-dashboard:
	.venv/bin/python ./scripts/web_dashboard.py --port 8080

compare:
	.venv/bin/python ./scripts/compare_detectors.py

benchmark:
	sudo ./scripts/benchmark_encrypted.sh --interface lo

test:
	python3 -m unittest discover -s tests -v
