#!/usr/bin/env bash
# Build the SPA and deploy the stack with cdkd.
# Usage: NOTIFY_EMAIL=you@example.com [AWS_PROFILE=dev] [AWS_REGION=ap-northeast-1] scripts/deploy.sh [extra cdkd args]
set -euo pipefail

: "${NOTIFY_EMAIL:?Set NOTIFY_EMAIL. Deploying without it removes the SNS email subscription.}"
profile="${AWS_PROFILE:-dev}"
region="${AWS_REGION:-ap-northeast-1}"
root="$(cd "$(dirname "$0")/.." && pwd)"

# Lambda code is bundled from the working tree, so uncommitted edits would be deployed.
if [[ -n "$(git -C "$root" status --porcelain -- packages scripts)" && "${ALLOW_DIRTY:-}" != 1 ]]; then
  echo "Uncommitted changes under packages/ or scripts/. Commit them or set ALLOW_DIRTY=1." >&2
  exit 1
fi

# The web build must exist: without packages/web/dist the stack drops the SPA deployment.
(cd "$root" && npm run build -w @sbom-tracker/web)

cd "$root/packages/infra"
AWS_REGION="$region" npx cdkd deploy TrackerStack --profile "$profile" -c "notifyEmail=$NOTIFY_EMAIL" "$@"
