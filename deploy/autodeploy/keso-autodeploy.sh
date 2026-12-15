#!/usr/bin/env bash
# Automatic deployment of Keso: polls Gitea main and deploys new commits.
# Installed as root-owned /usr/local/sbin/keso-autodeploy. It is deliberately
# NOT updated by a deployment: a push to main must not change what runs as root.
set -euo pipefail
umask 022

app_dir=${APP_DIR:-/opt/keso}
state_dir=${STATE_DIR:-/var/lib/keso-deploy}
repo_url=${REPO_URL:-gitea@10.0.0.30:Keso/Keso.git}
service=${SERVICE:-keso.service}
env_file=${KESO_ENV_FILE:-/etc/keso/keso.env}
build_user=${BUILD_USER:-keso-build}
systemctl_bin=${SYSTEMCTL:-systemctl}
export PATH="${NODE_DIR:-/opt/node22/bin}:$PATH"

migrations_applied=false
case "${1:-}" in
  "") ;;
  --migrations-applied) migrations_applied=true ;;
  *) echo "usage: keso-autodeploy [--migrations-applied]" >&2; exit 2 ;;
esac

mirror=$state_dir/mirror.git
build=$state_dir/build
export GIT_SSH_COMMAND="ssh -i $state_dir/id_ed25519 -o UserKnownHostsFile=$state_dir/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10"

app_git() { git -c safe.directory="$app_dir" -C "$app_dir" "$@"; }

exec 9>"$state_dir/lock"
flock -n 9 || exit 0

[ -d "$mirror" ] || git clone --quiet --mirror "$repo_url" "$mirror"
git -C "$mirror" fetch --quiet --prune origin
target=$(git -C "$mirror" rev-parse refs/heads/main)
current=$(app_git rev-parse HEAD)
[ "$target" != "$current" ] || exit 0

# A commit that already failed is not retried every minute.
if ! $migrations_applied && [ "$(cat "$state_dir/failed" 2>/dev/null || true)" = "$target" ]; then
  exit 0
fi

fail() {
  echo "$target" > "$state_dir/failed"
  echo "DEPLOY BLOCKED ($target): $*" >&2
  exit 1
}

git -C "$mirror" merge-base --is-ancestor "$current" "$target" \
  || fail "main is not a fast-forward of the deployed commit $current"
if ! $migrations_applied && ! git -C "$mirror" diff --quiet "$current" "$target" -- db; then
  fail "database files changed: apply the migrations (docs/runbook.md), then run keso-autodeploy --migrations-applied"
fi

echo "Building $target (deployed: $current)"
rm -rf "$build"
mkdir -p "$build" "$state_dir/home"
git -C "$mirror" archive "$target" | tar -x -C "$build"
chown -R "$build_user": "$build" "$state_dir/home"

# Repository code (install scripts, tests) never runs as root.
as_build() { runuser -u "$build_user" -- env -i HOME="$state_dir/home" PATH="$PATH" "$@"; }
(
  cd "$build" \
    && as_build npm ci --include=dev --no-audit --no-fund \
    && as_build npm run build \
    && as_build npm test
) || fail "install, build or tests failed; production was not touched"

for dir in dist node_modules; do
  [ -d "$build/$dir" ] && [ ! -L "$build/$dir" ] || fail "build produced no $dir directory"
  rm -rf "${app_dir:?}/$dir.new" "${app_dir:?}/$dir.prev"
  cp -a "$build/$dir" "$app_dir/$dir.new"
  chown -R "$(id -u):$(id -g)" "$app_dir/$dir.new"
  chmod -R go+rX "$app_dir/$dir.new"
done

bind_host=$(sed -n 's/^KESO_BIND_HOST=//p' "$env_file" | tail -1)
port=$(sed -n 's/^PORT=//p' "$env_file" | tail -1)
case "$bind_host" in ""|0.0.0.0) bind_host=127.0.0.1 ;; esac
health_url=${HEALTH_URL:-http://$bind_host:${port:-3000}/healthz}

healthy() {
  local _
  for _ in $(seq 1 "${HEALTH_TRIES:-30}"); do
    node -e 'fetch(process.argv[1],{signal:AbortSignal.timeout(3000)}).then(r=>process.exit(r.ok?0:1),()=>process.exit(1))' "$health_url" && return 0
    sleep 1
  done
  return 1
}

for dir in dist node_modules; do
  [ ! -e "$app_dir/$dir" ] || mv "$app_dir/$dir" "$app_dir/$dir.prev"
  mv "$app_dir/$dir.new" "$app_dir/$dir"
done
app_git fetch --quiet "$mirror" refs/heads/main
app_git reset --quiet --hard "$target"

if "$systemctl_bin" restart "$service" && healthy; then
  rm -f "$state_dir/failed"
  echo "Deployed $target"
  exit 0
fi

echo "Health check failed, restoring $current" >&2
for dir in dist node_modules; do
  if [ -e "$app_dir/$dir.prev" ]; then
    rm -rf "${app_dir:?}/$dir"
    mv "$app_dir/$dir.prev" "$app_dir/$dir"
  fi
done
app_git reset --quiet --hard "$current"
"$systemctl_bin" restart "$service" && healthy \
  || echo "CRITICAL: $service is still unhealthy after the rollback" >&2
fail "health check failed, previous version restored"
