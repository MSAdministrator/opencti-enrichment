.PHONY: all build run test cover vet fmt fmt-check tidy clean opencti-up opencti-down

BINARY := opencti-enrichment
PKG := ./cmd/opencti-enrichment

all: fmt-check vet test build

build:
	go build -o $(BINARY) $(PKG)

run:
	go run $(PKG)

test:
	go test ./... -race

cover:
	go test ./... -coverprofile=coverage.out
	go tool cover -func=coverage.out

vet:
	go vet ./...

fmt:
	gofmt -w .

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi

tidy:
	go mod tidy

clean:
	rm -f $(BINARY) coverage.out coverage.html

# Local OpenCTI stack for integration testing (see docker-compose.opencti.yml).
# Requires OPENCTI_ADMIN_TOKEN to be set to a UUID.
opencti-up:
	docker compose -f docker-compose.opencti.yml up -d

opencti-down:
	docker compose -f docker-compose.opencti.yml down -v
