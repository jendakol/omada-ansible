# Makefile for Omada Ansible Test Suite

.PHONY: help check e2e idempotence test test-all test-dhcp test-wireguard test-cleanup test-integration

help:
	@echo "Omada Ansible Test Suite"
	@echo ""
	@echo "Available targets:"
	@echo "  make check     - Offline checks (syntax-check + service unit tests, Docker only)"
	@echo "  make idempotence - Full integration twice; 2nd run must report changed=0"
	@echo "  make e2e       - omada-api end-to-end tests with a throwaway controller in Docker"
	@echo "  make test      - Run all tests"
	@echo "  make test-dhcp - Run DHCP reservations test"
	@echo "  make test-wireguard - Run WireGuard test"
	@echo "  make test-cleanup - Run auto-cleanup test"
	@echo "  make test-integration - Run full integration test"
	@echo "  ./run-test.sh <name> runs any single test (no argument lists them)"
	@echo ""

check:
	./check.sh

idempotence:
	./idempotence.sh

e2e:
	./e2e.sh

test: test-all

test-all:
	./run-all-tests.sh

test-dhcp:
	./run-test.sh infra_dhcp_reservations

test-wireguard:
	./run-test.sh services_wireguard

test-cleanup:
	./run-test.sh cleanup

test-integration:
	./run-test.sh full_integration
