export GO111MODULE=on
export GOPROXY=https://proxy.golang.org,direct

SHELL := /bin/bash

TLS_DIR = cmd/tls
TLS_NAME = osctrl-tls
TLS_CODE = ${TLS_DIR:=/*.go}

FRONTEND_DIR = frontend
FRONTEND_NAME = osctrl-frontend

API_DIR = cmd/api
API_NAME = osctrl-api
API_CODE = ${API_DIR:=/*.go}

CLI_DIR = cmd/cli
CLI_NAME = osctrl-cli
CLI_CODE = ${CLI_DIR:=/*.go}

MCP_DIR = cmd/mcp
MCP_NAME = osctrl-mcp
MCP_CODE = ${MCP_DIR:=/*.go}

DEST ?= /opt/osctrl

OUTPUT = bin
DIST = dist

STATIC_ARGS = -ldflags "-linkmode external -extldflags -static"
BUILD_ARGS = -ldflags "-s -w -X main.buildCommit=$(shell git rev-parse HEAD) -X main.buildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)"
SWAG_VERSION ?= v1.16.6
SWAG = go run github.com/swaggo/swag/cmd/swag@$(SWAG_VERSION)
SWAG_OUTPUT_DIR ?= $(API_DIR)/docs

.PHONY: build static clean tls cli api mcp mcp-static swagger openapi openapi-check release release-build release-check release-init clean-dist frontend frontend-install frontend-dev frontend-build frontend-test

# Build code according to caller OS and architecture
build:
	make tls
	make frontend
	make api
	make cli
	make mcp

# Build everything statically
static:
	make tls-static
	make api-static
	make cli-static
	make mcp-static

# Build TLS endpoint
tls:
	go build $(BUILD_ARGS) -o $(OUTPUT)/$(TLS_NAME) $(TLS_CODE)

# Build TLS endpoint statically
tls-static:
	go build $(BUILD_ARGS) $(STATIC_ARGS) -o $(OUTPUT)/$(TLS_NAME) -a $(TLS_CODE)

# Build API
api:
	go build $(BUILD_ARGS) -o $(OUTPUT)/$(API_NAME) $(API_CODE)

# Build API statically
api-static:
	go build $(BUILD_ARGS) $(STATIC_ARGS) -o $(OUTPUT)/$(API_NAME) -a $(API_CODE)

# Generate Swagger 2.0 YAML and JSON files from API annotations
swagger:
	$(SWAG) init -d $(API_DIR),$(API_DIR)/handlers,pkg/types,pkg/nodes,pkg/queries,pkg/environments,pkg/users,pkg/settings,pkg/tags,pkg/carves -g main.go -o $(SWAG_OUTPUT_DIR) --outputTypes yaml,json --parseDependencyLevel 1

# Generate Swagger 2.0 docs and update the OpenAPI 3 spec
openapi:
	./tools/update-openapi.sh

# Verify generated API docs are up to date
openapi-check:
	./tools/update-openapi.sh --check

# Build the CLI
cli:
	go build $(BUILD_ARGS) -o $(OUTPUT)/$(CLI_NAME) $(CLI_CODE)

# Build the CLI statically
cli-static:
	go build $(BUILD_ARGS) $(STATIC_ARGS) -o $(OUTPUT)/$(CLI_NAME) -a $(CLI_CODE)

# Build the MCP server
mcp:
	go build $(BUILD_ARGS) -o $(OUTPUT)/$(MCP_NAME) $(MCP_CODE)

# Build the MCP server statically
mcp-static:
	go build $(BUILD_ARGS) $(STATIC_ARGS) -o $(OUTPUT)/$(MCP_NAME) -a $(MCP_CODE)

# ---------------------------------------------------------------------------
# React admin frontend (Vite + TypeScript SPA, served by nginx)
# ---------------------------------------------------------------------------

# Install JS deps (use ci when a lockfile is present, install otherwise).
frontend-install:
	cd $(FRONTEND_DIR) && \
		if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; \
		else npm install --no-audit --no-fund; fi

# Local dev server (Vite on :5173, proxies /api → :8081).
frontend-dev:
	cd $(FRONTEND_DIR) && npm run dev

# Run vitest + tsc.
frontend-test:
	cd $(FRONTEND_DIR) && npm test && npm run check

# Build the production bundle into frontend/dist/.
frontend-build:
	cd $(FRONTEND_DIR) && npm run build

# Update the frontend dependencies (package.json + package-lock.json).
frontend-update:
	cd $(FRONTEND_DIR) && npm update --no-audit --no-fund

# One-shot: install + build (used by CI / Docker builds).
frontend: frontend-install frontend-build

# Clean the dist directory
clean-dist:
	rm -rf $(DIST)

# Delete all compiled binaries
clean:
	rm -rf $(OUTPUT)/$(TLS_NAME)
	rm -rf $(OUTPUT)/$(API_NAME)
	rm -rf $(OUTPUT)/$(CLI_NAME)
	make clean-dist

# Delete all dependencies go.sum files
clean_go:
	find . -name "go.sum" -type f -exec rm -rf {} \;

# Remove all unused dependencies
tidy:
	make clean
	make clean_go
	go mod tidy

# Keep dependencies up to date
deps-update:
ifeq (,$(wildcard go.mod))
	$(error Missing go.mod file)
endif
	go get -u ./...

# Install everything
# optional DEST=destination_path
install:
	make clean
	make build
	make install_tls
	make install_api
	make install_cli

# Install TLS server and restart service
# optional DEST=destination_path
install_tls:
	sudo systemctl stop $(TLS_NAME)
	sudo cp $(OUTPUT)/$(TLS_NAME) $(DEST)/$(OUTPUT)/$(TLS_NAME)
	sudo systemctl start $(TLS_NAME)

# Install API server and restart service
# optional DEST=destination_path
install_api:
	sudo systemctl stop $(API_NAME)
	sudo cp $(OUTPUT)/$(API_NAME) $(DEST)/$(OUTPUT)/$(API_NAME)
	sudo systemctl start $(API_NAME)

# Install CLI
# optional DEST=destination_path
install_cli:
	sudo cp $(OUTPUT)/$(CLI_NAME) $(DEST)/$(OUTPUT)/$(CLI_NAME)

# Install frontend
# optional DEST=destination_path
install_frontend:
	sudo rsync -av $(FRONTEND_DIR)/$(DIST)/ $(DEST)/$(FRONTEND_DIR)/
	sudo chown -R www-data:www-data $(DEST)/$(FRONTEND_DIR)

# Display systemd logs for TLS server
logs_tls:
	sudo journalctl -f -t $(TLS_NAME)

# Display docker logs for TLS server
docker_dev_logs_tls:
	docker logs -f $(TLS_NAME)-dev

# Display systemd logs for frontend server
logs_frontend:
	sudo journalctl -f -t $(FRONTEND_NAME)

# Display docker logs for frontend server
docker_dev_logs_frontend:
	docker logs -f $(FRONTEND_NAME)-dev

# Display systemd logs for API server
logs_api:
	sudo journalctl -f -t $(API_NAME)

# Display docker logs for API server
docker_dev_logs_api:
	docker logs -f $(API_NAME)-dev

# Display docker logs for nginx server
docker_dev_logs_nginx:
	docker logs -f osctrl-nginx-dev

# Display docker logs for osquery clients
docker_dev_logs_osquery-1:
	docker logs -f osctrl-osquery-1-dev

docker_dev_logs_osquery-2:
	docker logs -f osctrl-osquery-2-dev

docker_dev_logs_osquery-3:
	docker logs -f osctrl-osquery-3-dev

# Display docker logs for postgresql server
docker_dev_logs_postgresql:
	docker logs -f osctrl-postgres-dev

# Display docker logs for redis server
docker_dev_logs_redis:
	docker logs -f osctrl-redis-dev

# Docker shell into TLS server
docker_dev_shell_tls:
	docker exec -it $(TLS_NAME)-dev /bin/bash

# Docker shell into frontend server
docker_dev_shell_frontend:
	docker exec -it $(FRONTEND_NAME)-dev /bin/bash

# Docker shell into API server
docker_dev_shell_api:
	docker exec -it $(API_NAME)-dev /bin/bash

# Docker shell into osquery client
docker_dev_shell_osquery:
	docker exec -it osctrl-osquery-dev /bin/bash

# Docker shell into postgresql server
docker_dev_shell_postgres:
	docker exec -it osctrl-postgres-dev /bin/bash

# Docker shell into redis server
docker_dev_shell_redis:
	docker exec -it osctrl-redis-dev /bin/sh

# Generate self-signed TLS certificates for docker dev environment. Uses openssl.cnf
# if present, otherwise openssl.cnf.example. BASE_DOMAIN defaults to example.com and is
# filled in here because LibreSSL (stock macOS) does not support ENV:: in config files.
docker_dev_certs:
	sed 's/$${BASE_DOMAIN}/$(or $(BASE_DOMAIN),example.com)/g' \
		$(or $(wildcard deploy/docker/conf/tls/openssl.cnf),deploy/docker/conf/tls/openssl.cnf.example) | \
	openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \
		-keyout deploy/docker/conf/tls/osctrl.key \
		-out deploy/docker/conf/tls/osctrl.crt \
		-config /dev/stdin

# Build dev docker containers and run them (also generates new certificates)
docker_dev_build:
ifeq (,$(wildcard ./.env))
	$(error Missing .env file. Run: cp .env.example .env)
endif
ifeq (,$(wildcard ./deploy/docker/conf/tls/osctrl.crt))
	$(error Missing TLS certificate file. Run: make docker_dev_certs)
endif
ifeq (,$(wildcard ./deploy/docker/conf/tls/osctrl.key))
	$(error Missing TLS private key file. Run: make docker_dev_certs)
endif
	docker compose -f docker-compose-dev.yml build --provenance=false

# Build and run dev docker containers
make docker_dev:
	make docker_dev_build
	make docker_dev_up

# Run docker containers
docker_dev_up:
	docker compose -f docker-compose-dev.yml up

up-backend:
	docker compose -f docker-compose-dev.yml up osctrl-postgres osctrl-redis

# Takes down docker containers
docker_dev_down:
	docker compose -f docker-compose-dev.yml down

# Deletes all osctrl docker images and volumes
docker_dev_clean:
	docker images --format table | grep osctrl | awk '{print $$3}' | xargs -rI {} docker rmi -f {}
	docker volume ls | grep osctrl | awk '{print $$2}' | xargs -rI {} docker volume rm {}

# Rebuild only the TLS server
docker_dev_rebuild_tls:
	docker compose -f docker-compose-dev.yml up --force-recreate --no-deps -d --build $(TLS_NAME)

# Rebuild only the frontend server
docker_dev_rebuild_frontend:
	docker compose -f docker-compose-dev.yml up --force-recreate --no-deps -d --build $(FRONTEND_NAME)

# Rebuild only the CLI
docker_dev_rebuild_cli:
	docker compose -f docker-compose-dev.yml up --force-recreate --no-deps -d --build $(CLI_NAME)

# Rebuild only the API server
docker_dev_rebuild_api:
	docker compose -f docker-compose-dev.yml up --force-recreate --no-deps -d --build $(API_NAME)

# Assemble a published release; never compile or build local osctrl sources.
STAGING_COMPOSE = docker compose --env-file .env.staging -f docker-compose-staging.yml

.PHONY: docker_staging docker_staging_build docker_staging_pull docker_staging_up docker_staging_down docker_staging_logs docker_staging_certs docker_staging_check

docker_staging: docker_staging_up

# Compatibility with the dev workflow: staging "build" only pulls images.
docker_staging_build: docker_staging_pull

docker_staging_pull:
	$(STAGING_COMPOSE) pull

docker_staging_up:
	$(STAGING_COMPOSE) up -d --no-build --pull always --force-recreate --wait --wait-timeout 180

docker_staging_down:
	$(STAGING_COMPOSE) down

docker_staging_logs:
	$(STAGING_COMPOSE) logs -f

# Local testing certificate; use your own certificate for a remote staging host.
docker_staging_certs:
	@test ! -e deploy/docker/conf/staging/tls/osctrl.key -a ! -e deploy/docker/conf/staging/tls/osctrl.crt || { echo "Staging certificate/key already exists; refusing to overwrite it"; exit 1; }
	mkdir -p deploy/docker/conf/staging/tls
	openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \
		-keyout deploy/docker/conf/staging/tls/osctrl.key \
		-out deploy/docker/conf/staging/tls/osctrl.crt \
		-subj '/CN=localhost' \
		-addext 'subjectAltName=DNS:localhost,DNS:osctrl-nginx,IP:127.0.0.1'

docker_staging_check:
	python3 tools/test_docker_staging.py

# The dev stack with osctrl installed from packages.osctrl.net. PACKAGES_IMAGE
# selects the distribution: debian, ubuntu (APT), almalinux, rockylinux,
# fedora (dnf) or archlinux (pacman):
#   make docker_packages PACKAGES_IMAGE=almalinux:9
PACKAGES_IMAGE ?= debian:12
# Arch Linux's image is amd64 only.
PACKAGES_PLATFORM ?= $(if $(findstring archlinux,$(PACKAGES_IMAGE)),linux/amd64)
# There is no osctrl single-machine package for RPM, and systemd does not boot
# in an emulated Arch Linux container.
PACKAGES_SINGLE = debian% ubuntu% $(if $(filter x86_64,$(shell uname -m)),archlinux%)
PACKAGES_COMPOSE = PACKAGES_IMAGE=$(PACKAGES_IMAGE) PACKAGES_PLATFORM=$(PACKAGES_PLATFORM) \
	docker compose -f docker-compose-packages.yml $(if $(filter $(PACKAGES_SINGLE),$(PACKAGES_IMAGE)),--profile single)

.PHONY: docker_packages docker_packages_build docker_packages_up docker_packages_down docker_packages_logs docker_packages_check

docker_packages: docker_packages_build docker_packages_up

# No cache: a cached layer would keep the previous release's packages.
docker_packages_build:
	$(PACKAGES_COMPOSE) build --no-cache --pull

docker_packages_up:
	$(PACKAGES_COMPOSE) up -d --no-build --force-recreate

# Also deletes the stack's database, so the next distribution starts clean.
docker_packages_down:
	docker compose -f docker-compose-packages.yml --profile single down -v

docker_packages_logs:
	$(PACKAGES_COMPOSE) logs -f

docker_packages_check:
	./tools/test_docker_packages.sh

# Deploy osctrl in a single server using the provision.sh script
# DEV_ENV and DEV_USER have defaults, DEV_IP is required:
#   make provision_dev DEV_IP=192.168.1.10
DEV_ENV ?= dev
DEV_USER ?= $(USER)
provision_dev:
	@test -n "$(DEV_IP)" || { echo "DEV_IP is required, for example: make provision_dev DEV_IP=192.168.1.10"; exit 1; }
	./deploy/provision.sh -m "$(DEV_ENV)" -s /home/$(DEV_USER)/osctrl -t self -p all --nginx --postgres -E -R --tls-hostname "$(DEV_IP)" --admin-hostname "$(DEV_IP)" --api-hostname "$(DEV_IP)" -X admin

# Run linter
lint:
	golangci-lint run

# Run all tests
test:
	go clean -testcache ./...
	go test ./utils -v
	go test ./cmd/tls/handlers -v

# Check test coverage
test_cover:
	cd utils && go test -cover .
	cd cmd/tls/handlers && go test -cover .

# Build snapshot binaries with GoReleaser
release-build:
	make clean-dist
	./tools/gorelease.sh build

# Check GoReleaser configuration
release-check:
	./tools/gorelease.sh check

# Initialize GoReleaser configuration
release-init:
	./tools/gorelease.sh init

# Create a release (requires tag)
release:
	make clean-dist
	./tools/gorelease.sh release

# Build and test release locally
release-test:
	make release-build
	@echo "Testing built binaries..."
	@for binary in $(DIST)/osctrl-*; do \
		if [ -f "$$binary" ] && [ -x "$$binary" ]; then \
			echo "Testing $$binary"; \
			$$binary --version || $$binary version || echo "No version flag available"; \
		fi; \
	done

# Merge locally develop into main, usually to prepare for release
develop-merge:
	git pull
	git checkout main
	git pull origin main
	git merge develop
	git push origin main
