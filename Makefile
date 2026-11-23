VERSION ?= 0.0.1-dev
LDFLAGS := -s -w -X main.version=$(VERSION)
STATICCHECK ?= $(shell go env GOPATH)/bin/staticcheck

.PHONY: build test vet lint fmt check clean release

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/sandboxai ./cmd/sandboxai

test:
	go test -race ./...

vet:
	for os in darwin linux windows; do GOOS=$$os go vet ./... || exit 1; done

lint:
	for os in darwin linux windows; do GOOS=$$os $(STATICCHECK) ./... || exit 1; done

fmt:
	gofmt -l -w .

check: fmt lint vet test

clean:
	rm -rf bin

# make release RELEASE=X.Y.Z (on a Mac): escape tests, README version, tag, push.
# Versions are SemVer 2.0.0 (ADR 0019); no build metadata. 0.x is a GitHub pre-release.
# The release workflow builds and publishes on Linux.
SEMVER_ID := (0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)
SEMVER := ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-$(SEMVER_ID)(\.$(SEMVER_ID))*)?$$
release:
	@printf '%s\n' "$(RELEASE)" | grep -Eq '$(SEMVER)' || { echo "usage: make release RELEASE=X.Y.Z (SemVer, no 'v')"; exit 1; }
	@! git rev-parse -q --verify "refs/tags/v$(RELEASE)" >/dev/null || { echo "tag v$(RELEASE) exists"; exit 1; }
	@test "$$(git branch --show-current)" = main || { echo "not on main"; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "working tree not clean"; exit 1; }
	$(MAKE) check
	$(MAKE) build VERSION=$(RELEASE)
	./bin/sandboxai doctor --test
	@test -z "$$(git status --porcelain)" || { echo "make check changed files; review and commit them first"; exit 1; }
	prev=$$(git describe --tags --abbrev=0 | sed 's/^v//; s/\./\\./g'); \
	sed -i.bak "s/$$prev/$(RELEASE)/g" README.md && rm README.md.bak
	git commit -qam "chore(release): v$(RELEASE)"
	git tag -a v$(RELEASE) -m v$(RELEASE)
	git push --atomic origin main v$(RELEASE)
