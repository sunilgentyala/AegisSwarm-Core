# AegisSwarm-Core developer entry points.
# Run `make help` for the list. `make check` runs everything CI runs.

GO       ?= go
OPA      ?= opa
POLICIES := policies

.DEFAULT_GOAL := help
.PHONY: help test test-race vet fmt fmt-check policy vuln lint check

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*## "}; {printf "  %-12s %s\n", $$1, $$2}'

test: ## Run all Go tests (guardrails, identity, execution, integration, vulnerability simulation)
	$(GO) test ./... -count=1 -timeout 120s

test-race: ## Run all Go tests with the race detector (needs cgo)
	$(GO) test ./... -race -count=1 -timeout 180s

vet: ## Run go vet
	$(GO) vet ./...

fmt: ## Format Go sources (and Rego if opa is installed) in place
	$(GO) fmt ./...
	@if command -v $(OPA) >/dev/null 2>&1; then $(OPA) fmt --write $(POLICIES)/; 		else echo "opa not found, skipped Rego formatting"; fi

fmt-check: ## Fail if any Go file is not gofmt-clean (read-only)
	@out="$$(gofmt -l .)"; 	if [ -n "$$out" ]; then echo "gofmt would change:"; echo "$$out"; exit 1; fi

policy: require-opa ## Lint, check and unit-test the Rego policies (needs the opa binary)
	$(OPA) fmt --diff --fail $(POLICIES)/
	$(OPA) check $(POLICIES)/
	$(OPA) test $(POLICIES)/ -v

vuln: ## Scan dependencies and stdlib with govulncheck
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

lint: vet fmt-check ## go vet plus format check

check: lint test policy vuln ## Everything CI runs

.PHONY: require-opa
require-opa:
	@command -v $(OPA) >/dev/null 2>&1 || { \
		echo "opa not found. Install it from https://www.openpolicyagent.org/docs/latest/#running-opa"; \
		echo "or set OPA=/path/to/opa."; exit 1; }
