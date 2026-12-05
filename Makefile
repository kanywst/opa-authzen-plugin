GO := go
PKG := github.com/dyokto/opa-authzen-plugin

BIN := opa-authzen-plugin

.PHONY: all
all: build

.PHONY: build
build:
	$(GO) build -o $(BIN) ./cmd/opa-authzen-plugin

.PHONY: test
test:
	$(GO) test -v ./...

# The release matrix, the asset names, the checksums, the SBOM and the
# signature all live in .goreleaser.yaml. This target runs the same pipeline
# locally in snapshot mode so a release can be inspected before it is tagged;
# signing is skipped because keyless signing needs a CI OIDC token.
.PHONY: release
release:
	$(GO) run github.com/goreleaser/goreleaser/v2@$(GORELEASER_VERSION) release --snapshot --clean --skip=sign

.PHONY: clean
clean:
	rm -f $(BIN)
	rm -rf dist .authzen-spec

.PHONY: fmt
fmt:
	$(GO) fmt ./...

.PHONY: vet
vet:
	$(GO) vet ./...

# Tool versions. These are deliberately not tracked in go.mod: golangci-lint and
# go-licenses are programs, not importable packages, so a require directive only
# bloats the dependency graph of anyone importing ./plugin.
GOLANGCI_LINT_VERSION ?= v2.15.0
GO_LICENSES_VERSION ?= v1.6.0
GORELEASER_VERSION ?= v2.18.0
# grype runs from its image, so this is an image tag.
GRYPE_VERSION ?= v0.121.1

.PHONY: print-golangci-lint-version
print-golangci-lint-version:
	@echo $(GOLANGCI_LINT_VERSION)

# Preview the GitHub Release body for a tag, e.g. `make release-notes TAG=v0.9.0`.
.PHONY: release-notes
release-notes:
	@build/release-notes.sh $(TAG)

.PHONY: print-goreleaser-version
print-goreleaser-version:
	@echo $(GORELEASER_VERSION)

.PHONY: lint
lint:
	$(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run

.PHONY: licenses
licenses:
	$(GO) run github.com/google/go-licenses@$(GO_LICENSES_VERSION) check ./...

IMAGE := ghcr.io/dyokto/opa-authzen-plugin
DOCKER_VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: docker-build
docker-build:
	docker build -t $(IMAGE):$(DOCKER_VERSION) .

# Scan the image for vulnerabilities that already have a fix. govulncheck covers
# the Go side; this is what sees the alpine packages the image ships. Unfixed
# findings are reported by grype but do not fail the target, since there is
# nothing to upgrade to.
.PHONY: image-scan
image-scan: docker-build
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
	docker save $(IMAGE):$(DOCKER_VERSION) -o "$$tmp/image.tar" && \
	docker run --rm -v "$$tmp/image.tar:/image.tar:ro" anchore/grype:$(GRYPE_VERSION) \
		docker-archive:/image.tar --only-fixed --fail-on high

# --addr is not optional here: OPA binds localhost by default, which a published
# port cannot reach from outside the container.
.PHONY: docker-run
docker-run:
	docker run --rm -p 8181:8181 \
		-v $(PWD)/example:/example:ro \
		$(IMAGE):$(DOCKER_VERSION) \
		run --server --addr 0.0.0.0:8181 --config-file /example/config.yaml /example/policy.rego

# openid/authzen has no license, so its artifacts are fetched, not vendored.
AUTHZEN_SPEC_REF ?= 6ed00bad5daa8f6eef6f2aef1f124442beeb8382
AUTHZEN_SPEC_DIR := .authzen-spec

.PHONY: authzen-spec
authzen-spec:
	@build/fetch-sparse.sh https://github.com/openid/authzen.git $(AUTHZEN_SPEC_REF) $(AUTHZEN_SPEC_DIR) \
		/api/schemas/ /interop/authzen-todo-backend/ \
		/interop/authzen-search-demo/data/ /interop/authzen-search-demo/test-harness/

.PHONY: test-contract
test-contract: authzen-spec
	AUTHZEN_SPEC_DIR=$(abspath $(AUTHZEN_SPEC_DIR)) $(GO) test -v -run 'TestSpecSchema' ./internal/

# Needs node and yarn.
.PHONY: test-harness
test-harness: build authzen-spec
	build/run-todo-harness.sh ./$(BIN) $(AUTHZEN_SPEC_DIR) interop/todo
	build/run-search-harness.sh ./$(BIN) $(AUTHZEN_SPEC_DIR)

.PHONY: test-interop
test-interop: docker-build
	@echo "==> Running interop Todo E2E tests"
	@$(MAKE) -C interop/todo integration-test PDP_IMAGE=$(IMAGE) PDP_VERSION=$(DOCKER_VERSION)

# Checks the interop policy with the OPA this plugin links, so an OPA bump
# that breaks it fails here.
.PHONY: test-interop-rego
test-interop-rego: build
	./$(BIN) check interop/todo/policy/ interop/todo/data/
	./$(BIN) fmt --fail --diff interop/todo/policy/
	./$(BIN) test interop/todo/policy/ interop/todo/data/ -v

# Re-renders demo/demo-dark.gif and demo/demo-light.gif for the README.
# Needs vhs v0.12.1; see demo/render.sh.
.PHONY: demo-gif
demo-gif:
	demo/render.sh
