VERSION ?= 0.0.1-dev
LDFLAGS := -s -w -X main.version=$(VERSION)
STATICCHECK ?= $(shell go env GOPATH)/bin/staticcheck

.PHONY: build test vet lint fmt check clean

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
