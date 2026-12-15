#!/usr/bin/env bash
# A rollback is intentionally an explicit, human-confirmed production action.
set -euo pipefail
if [ "$#" -ne 2 ] || [ "$1" != "--confirm-production" ]; then
  echo "usage: $0 --confirm-production <known-good-git-revision>" >&2
  exit 2
fi
revision=$2
repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
npm_bin=${NPM_BIN:-/opt/node22/bin/npm}
cd "$repo_dir"
git diff --quiet && git diff --cached --quiet || { echo "Refusing rollback: working tree is dirty" >&2; exit 1; }
git rev-parse --verify --quiet "${revision}^{commit}" >/dev/null
git checkout --detach "$revision"
NODE_ENV=development "$npm_bin" run build
systemctl restart keso.service
systemctl --no-pager --full status keso.service
echo "Rollback active at $(git rev-parse HEAD). Database migrations are not rolled back automatically."
