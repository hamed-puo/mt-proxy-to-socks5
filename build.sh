#!/usr/bin/env bash
# Build a static linux/amd64 binary into ./mtsocks
set -euo pipefail
cd "$(dirname "$0")"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o mtsocks .
echo "built: $(pwd)/mtsocks"
