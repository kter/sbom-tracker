#!/usr/bin/env bash
# Create (or reset) the Cognito user that the E2E tests sign in with, and store
# its password in SSM Parameter Store as a SecureString (AWS-managed key, no cost).
# The password is generated here and never printed.
#
# Usage: [AWS_PROFILE=dev] [AWS_REGION=ap-northeast-1] scripts/create-e2e-user.sh
set -euo pipefail

export AWS_PROFILE="${AWS_PROFILE:-dev}"
export AWS_REGION="${AWS_REGION:-ap-northeast-1}"
username="${E2E_USERNAME:-e2e@sbom-tracker.invalid}"
parameter="${E2E_PASSWORD_PARAMETER:-/sbom-tracker/dev/e2e-password}"

# Take the pool id from the deployed SPA config so the script always targets this stack.
pool_id="$(curl -fsS https://sbom-tracker.dev.devtools.site/config.json | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["userPoolId"])')"

password="E2e-$(openssl rand -base64 33 | tr -dc 'A-Za-z0-9' | head -c 28)-9a"

if ! aws cognito-idp admin-get-user --user-pool-id "$pool_id" --username "$username" >/dev/null 2>&1; then
  aws cognito-idp admin-create-user --user-pool-id "$pool_id" --username "$username" \
    --user-attributes "Name=email,Value=$username" Name=email_verified,Value=true \
    --message-action SUPPRESS >/dev/null
fi
aws cognito-idp admin-set-user-password --user-pool-id "$pool_id" --username "$username" \
  --password "$password" --permanent
aws ssm put-parameter --name "$parameter" --type SecureString --overwrite \
  --description "Password of the SBOM Tracker E2E user $username" --value "$password" >/dev/null
unset password

echo "E2E user $username is ready in $pool_id; password stored in SSM $parameter"
