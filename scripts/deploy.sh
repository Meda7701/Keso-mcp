#!/usr/bin/env bash
# Deliberately dry-run unless a human supplies --confirm-production.
set -euo pipefail
confirm=false
skip_migrate=false
for arg in "$@"; do
  case "$arg" in
    --confirm-production) confirm=true ;;
    --dry-run) ;;
    --skip-migrate) skip_migrate=true ;;
    *) echo "usage: $0 [--dry-run] [--skip-migrate] [--confirm-production]" >&2; exit 2 ;;
  esac
done
repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
node_bin=${NODE_BIN:-/opt/node22/bin/node}
npm_bin=${NPM_BIN:-/opt/node22/bin/npm}
env_file=${KESO_ENV_FILE:-/etc/keso/keso.env}
test -x "$node_bin" || { echo "Node 22 is required at $node_bin" >&2; exit 1; }
cd "$repo_dir"
NODE_ENV=development "$npm_bin" run build
if ! $confirm; then
  if $skip_migrate; then
    echo "DRY RUN: build passed. Would skip migrations, restart keso.service, and run the local Node health check."
  else
    echo "DRY RUN: build passed. Would run migrations, restart keso.service, and run the local Node health check."
  fi
  exit 0
fi
test -r "$env_file" || { echo "Missing unreadable environment file: $env_file" >&2; exit 1; }
set -a
# shellcheck disable=SC1090
source "$env_file"
set +a
if $skip_migrate; then
  echo "WARNING: skipping migrations; they must have been applied and verified before this restart." >&2
elif ! NODE_ENV=production "$npm_bin" run migrate; then
  echo "Migration failed. Production was not restarted." >&2
  echo "Apply migrations with an authorized PostgreSQL role using the manual procedure in docs/runbook.md, then rerun with --skip-migrate." >&2
  exit 1
fi
systemctl restart keso.service
systemctl --no-pager --full status keso.service
health_url="http://${KESO_BIND_HOST:-127.0.0.1}:${PORT:-3000}/healthz"
# systemd reports the service started before Node listens: retry for a while.
for _ in $(seq 1 15); do
  "$node_bin" "$repo_dir/scripts/http-healthcheck.mjs" "$health_url" 2>/dev/null && exit 0
  sleep 1
done
"$node_bin" "$repo_dir/scripts/http-healthcheck.mjs" "$health_url"
