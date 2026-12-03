SHELL := /bin/sh
GO ?= go
GOLANGCI_LINT ?= golangci-lint
PRETTIER ?= ./e2e/node_modules/.bin/prettier
TSC ?= ./e2e/node_modules/.bin/tsc
RELEASE_VERSION ?=
export RELEASE_VERSION
GOFLAGS ?=
FUZZTIME ?= 10s
PLAYWRIGHT_CHROMIUM_EXECUTABLE ?=

.PHONY: demo-cert help node-deps format format-check lint test test-race test-fuzz-smoke benchmark e2e-typecheck example-build import-graph-check license-check readme-check browser-fixtures e2e e2e-headed mod-check ci-docs ci test-minimum consumer-check release-install-check

help:
	@echo 'Targets:'
	@echo '  make format           - rewrite Go and Markdown formatting'
	@echo '  make format-check     - fail when Go or Markdown files are not formatted'
	@echo '  make lint             - run golangci-lint'
	@echo '  make test             - run go test ./...'
	@echo '  make test-race        - run go test -race ./...'
	@echo '  make test-fuzz-smoke  - run each bounded fuzz target separately'
	@echo '  make benchmark        - run allocation-reporting Go benchmarks'
	@echo '  make e2e-typecheck    - run strict TypeScript checking'
	@echo '  make example-build    - build public examples'
	@echo '  make test-minimum     - run tests with Go 1.27.0'
	@echo '  make release-install-check RELEASE_VERSION=<fixed-version> - test a published revision without replace'
	@echo '  make consumer-check   - test an independent public-API consumer module'
	@echo '  make import-graph-check - verify root import graph boundaries'
	@echo '  make license-check    - verify dependency license manifest coverage'
	@echo '  make readme-check     - verify README references compile-checked examples'
	@echo '  make browser-fixtures - regenerate virtual-authenticator browser fixtures'
	@echo '  make demo-cert        - generate the shared local HTTPS certificate'
	@echo '  make e2e              - run Playwright tests against the public quickstart'
	@echo '  make e2e-headed       - run Playwright tests against the public quickstart headed'
	@echo '  make mod-check        - verify module tidy without modifying files'
	@echo '  make ci               - run the local CI gate'

node-deps:
	npm --prefix e2e ci

format: node-deps
	$(GOLANGCI_LINT) fmt ./...
	$(PRETTIER) --ignore-path .gitignore --write .

format-check: node-deps
	$(GOLANGCI_LINT) fmt -d ./...
	$(PRETTIER) --ignore-path .gitignore --check .

lint:
	$(GOLANGCI_LINT) version
	$(GOLANGCI_LINT) run ./...

test:
	$(GO) test $(GOFLAGS) -cover ./...

test-race:
	$(GO) test $(GOFLAGS) -race ./...

test-fuzz-smoke:
	@if ! grep -R "^func Fuzz" --include='*_test.go' . >/dev/null 2>&1; then \
		echo 'test-fuzz-smoke: no fuzz targets found'; \
	else \
		grep -R -n "^func Fuzz" --include='*_test.go' . | while IFS=: read -r file _ rest; do \
			dir=$$(dirname "$$file"); \
			pkg="./$${dir#./}"; \
			if [ "$$pkg" = "./." ]; then pkg="."; fi; \
			name=$$(printf '%s\n' "$$rest" | sed -E 's/^func (Fuzz[[:alnum:]_]*)\(.*$$/\1/'); \
			echo "test-fuzz-smoke: $$pkg $$name"; \
			$(GO) test $(GOFLAGS) "$$pkg" -run '^$$' -fuzz "^$$name$$" -timeout 15m -fuzztime=$(FUZZTIME) || exit $$?; \
		done; \
	fi

benchmark:
	$(GO) test $(GOFLAGS) -run '^$$' -bench . -benchmem ./...

e2e-typecheck: node-deps
	$(TSC) --noEmit -p e2e/tsconfig.json

example-build:
	$(GO) test $(GOFLAGS) ./examples/...

test-minimum:
	GOTOOLCHAIN=go1.27.0 $(GO) test $(GOFLAGS) ./...
	GOTOOLCHAIN=go1.27.0 $(MAKE) consumer-check

release-install-check:
	$(GO) run ./tools/checkinstall

consumer-check:
	cd tests/consumer && GOWORK=off $(GO) test -mod=readonly $(GOFLAGS) ./...

import-graph-check:
	@deps="$$(GOWORK=off $(GO) list -deps .)"; \
	for dep in $$deps; do \
		case "$$dep" in \
			net/http|github.com/islishude/webauthn/attestation/*|github.com/islishude/webauthn/transport*|github.com/islishude/webauthn/browser*|github.com/islishude/webauthn/crypto/standard*|github.com/islishude/webauthn/storage*|github.com/islishude/webauthn/http*|github.com/islishude/webauthn/preset*|github.com/islishude/webauthn/codec/cbor*) \
				echo "import-graph-check: forbidden root dependency $$dep"; \
				exit 1; \
				;; \
		esac; \
	done; \
	echo 'import-graph-check: root package import graph is within documented boundaries'

license-check:
	$(GO) run ./tools/checklicenses -manifest docs/dependencies.json

readme-check:
	@for path in examples/manual examples/http examples/passkey examples/attestation examples/quickstart examples/integration docs/integration.md docs/release.md; do \
		if ! grep -F "$$path" README.md >/dev/null; then \
			echo "readme-check: README.md does not reference $$path"; \
			exit 1; \
		fi; \
	done
	@if grep -n '^```go$$' README.md >/dev/null; then \
		echo 'readme-check: move Go snippets into compile-checked examples'; \
		exit 1; \
	fi
	@echo 'readme-check: README references compile-checked examples and release notes'

browser-fixtures: node-deps
	PLAYWRIGHT_MODULE_DIR="$(CURDIR)/e2e/node_modules" PLAYWRIGHT_CHROMIUM_EXECUTABLE="$(PLAYWRIGHT_CHROMIUM_EXECUTABLE)" node scripts/generate-browser-fixtures.mjs

demo-cert:
	@mkdir -p .local/certs
	mkcert -cert-file .local/certs/demo.pem -key-file .local/certs/demo-key.pem demo.webauthn.localhost

e2e: node-deps demo-cert
	npx --prefix e2e playwright install --with-deps chromium
	npm --prefix e2e test

e2e-headed: node-deps demo-cert
	npm --prefix e2e run test:headed

mod-check:
	$(GO) mod tidy -diff
	cd tests/consumer && GOWORK=off $(GO) mod tidy -diff

ci-docs:
	@test -f LICENSE
	@test -f SECURITY.md
	@test -f CHANGELOG.md
	@test -f docs/persistence.md
	@test -f examples/integration/README.md
	@test -f .github/workflows/release-install.yml
	@test -f docs/integration.md
	@test -f README.md
	@test -f AGENTS.md
	@test -f docs/technical.md
	@test -f docs/protocol-map.md
	@test -f docs/api-boundaries.md
	@test -f docs/security-model.md
	@test -f docs/testing.md
	@test -f docs/ci.md
	@test -f docs/release.md
	@test -f docs/dependencies.json
	@test -f .github/workflows/ci.yml
	@test -f .golangci.yml
	@test -f .gitattributes
	@echo 'ci-docs: required docs and quality configuration are present'

ci: ci-docs readme-check format-check e2e-typecheck lint test test-race test-fuzz-smoke example-build consumer-check import-graph-check license-check mod-check
