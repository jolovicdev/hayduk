#!/usr/bin/env sh
# Tear the whole lab down, vulnbox profile included, volumes with it.
set -eu
cd "$(dirname "$0")"
docker compose --profile vulnbox down -v
