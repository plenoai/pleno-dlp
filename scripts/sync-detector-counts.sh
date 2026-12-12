#!/usr/bin/env bash
cd "$(git rev-parse --show-toplevel)" || exit 1
exec go run ./scripts/sync-detector-counts
