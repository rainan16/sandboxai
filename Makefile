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

# make release RELEASE=X.Y.Z[-alpha.N] (on a Mac): escape tests, README version, tag, push.
# The release workflow builds and publishes on Linux.
release:
	@case "$(RELEASE)" in ""|v*) echo "usage: make release RELEASE=X.Y.Z[-alpha.N]"; exit 1;; esac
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
