GO      ?= go
BIN_DIR ?= bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/nahom-d54/tg-s3/internal/version.Version=$(VERSION)

.PHONY: build test test-race test-integration vet fmt keys migrate-up migrate-down migrate-status \
        run docker-build up down logs backup restore clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/tg-s3-server ./cmd/server
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/tg-s3-worker ./cmd/worker
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/tg-s3-migrate ./cmd/migrate
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/tg-s3-keygen ./cmd/keygen
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/tg-s3-manifest-export ./cmd/manifest-export

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

# Runs unit + PostgreSQL integration tests. Requires TEST_DATABASE_URL.
test-integration:
	@test -n "$(TEST_DATABASE_URL)" || (echo "TEST_DATABASE_URL is required, e.g. postgres://tgs3:tgs3@localhost:5432/tgs3?sslmode=disable" && exit 1)
	$(GO) test -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l .

keys:
	$(GO) run ./cmd/keygen

migrate-up:
	$(GO) run ./cmd/migrate up

migrate-down:
	$(GO) run ./cmd/migrate down 1

migrate-status:
	$(GO) run ./cmd/migrate status

run:
	$(GO) run ./cmd/server

docker-build:
	docker build --build-arg VERSION=$(VERSION) -t tg-s3:$(VERSION) .

up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f server worker

backup:
	./scripts/backup-postgres.sh

restore:
	./scripts/restore-postgres.sh $(FILE)

clean:
	rm -rf $(BIN_DIR)
