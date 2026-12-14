#!/usr/bin/env bash
# Reproducible local checks (Linux or Windows). Windows-only integration tests are NOT run
# here on purpose: on Linux they would report NOT_RUN anyway.
set -euo pipefail

export DOTNET_ROOT="${DOTNET_ROOT:-$HOME/.dotnet}"
export PATH="$DOTNET_ROOT:$PATH"

cd "$(dirname "$0")/.."

echo "== restore"
dotnet restore

echo "== build"
dotnet build -c Debug --no-restore

echo "== unit tests (net10.0, cross-platform)"
dotnet test tests/BrowserGuard.UnitTests --no-build

echo "== all checks passed"
