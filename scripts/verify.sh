#!/usr/bin/env bash
# vet + race tests against real Postgres, inside a Go container (WSL Docker).
set -euo pipefail
cd "$(dirname "$0")/.."

docker compose up -d --wait
# conveyor is a local replace (../conveyor), so both trees are mounted.
docker run --rm --network host \
  -v "$PWD:/src/relay" \
  -v "$PWD/../conveyor:/src/conveyor:ro" \
  -v relay_go_mod:/go/pkg/mod \
  -v relay_go_build:/root/.cache/go-build \
  -w /src/relay \
  -e "DATABASE_URL=postgres://relay:relay@127.0.0.1:${RELAY_POSTGRES_PORT:-55433}/relay?sslmode=disable" \
  -e CGO_ENABLED=1 -e GOFLAGS=-buildvcs=false \
  golang:1.27.2 \
  bash -c 'go version && test -z "$(gofmt -l .)" && go vet ./... && go test -race -count=1 ./...'
