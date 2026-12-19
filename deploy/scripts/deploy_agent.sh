#!/usr/bin/env bash
# Deploy the AcquireKit storage, IAM, tool (Lambda) and AgentCore (Gateway, Runtime)
# stacks into the parent account.
#
# Usage:
#   ACQUIREKIT_PARENT_ACCOUNT_ID=<PARENT_ACCOUNT_ID> \
#   ACQUIREKIT_ACQUIRED_ACCOUNT_IDS=<ACQUIRED_ACCOUNT_ID>[,<ACQUIRED_ACCOUNT_ID>...] \
#   deploy/scripts/deploy_agent.sh
#
# Optional: ACQUIREKIT_ACQUIRED_ORG_ID (adds an aws:ResourceOrgID condition),
# ACQUIREKIT_PERMISSIONS_BOUNDARY_ARN (boundary on every role),
# ACQUIREKIT_RESERVED_CONCURRENCY (per tool Lambda; unset by default),
# ACQUIREKIT_RUNTIME_JWT_DISCOVERY_URL and ACQUIREKIT_RUNTIME_JWT_ALLOWED_CLIENTS
# (require a JWT to invoke the agent). Extra arguments go to `cdk deploy`.
# Needs: python3.11+ with pip, the AWS CDK CLI (npx aws-cdk works), and AWS
# credentials for the parent account in the environment. CDK builds the
# Lambda dependency layer (arm64 Linux wheels) during synth with the local
# pip, or with Docker if pip cannot. Docker is needed to build the arm64 agent
# image at deploy time.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${ACQUIREKIT_PARENT_ACCOUNT_ID:?set ACQUIREKIT_PARENT_ACCOUNT_ID}"
: "${ACQUIREKIT_ACQUIRED_ACCOUNT_IDS:?set ACQUIREKIT_ACQUIRED_ACCOUNT_IDS (comma-separated account IDs)}"
export ACQUIREKIT_REGION="${ACQUIREKIT_REGION:-us-east-1}"
PYTHON="${PYTHON:-python3}"

"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else "Python 3.11 or newer is required")'

CONTEXT=(-c "acquired_account_ids=$ACQUIREKIT_ACQUIRED_ACCOUNT_IDS")
if [ -n "${ACQUIREKIT_ACQUIRED_ORG_ID:-}" ]; then
  CONTEXT+=(-c "acquired_org_id=$ACQUIREKIT_ACQUIRED_ORG_ID")
fi
if [ -n "${ACQUIREKIT_PERMISSIONS_BOUNDARY_ARN:-}" ]; then
  CONTEXT+=(-c "permissions_boundary_arn=$ACQUIREKIT_PERMISSIONS_BOUNDARY_ARN")
fi

if [ -n "${ACQUIREKIT_RESERVED_CONCURRENCY:-}" ]; then
  CONTEXT+=(-c "reserved_concurrency=$ACQUIREKIT_RESERVED_CONCURRENCY")
fi
if [ -n "${ACQUIREKIT_RUNTIME_JWT_DISCOVERY_URL:-}" ]; then
  CONTEXT+=(-c "runtime_jwt_discovery_url=$ACQUIREKIT_RUNTIME_JWT_DISCOVERY_URL")
  CONTEXT+=(-c "runtime_jwt_allowed_clients=${ACQUIREKIT_RUNTIME_JWT_ALLOWED_CLIENTS:?set ACQUIREKIT_RUNTIME_JWT_ALLOWED_CLIENTS}")
fi

cd "$ROOT/deploy/cdk"
"$PYTHON" -m pip install --quiet -e "${ROOT}[deploy]"
npx --yes aws-cdk@2 deploy --all --require-approval broadening "${CONTEXT[@]}" "$@"
