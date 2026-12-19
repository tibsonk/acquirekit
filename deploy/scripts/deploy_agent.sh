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
# (require a JWT to invoke the agent), ACQUIREKIT_AGENT_RUNTIME_MODE (zip, the
# default, or container), ACQUIREKIT_REQUIRE_APPROVAL (broadening by default; never
# for unattended runs). Extra arguments go to `cdk deploy`.
# Needs: python3.11+ with pip, Node.js (npx aws-cdk works), and AWS credentials for
# the parent account in the environment. No Docker: CDK builds the Lambda dependency
# layer and the agent zip with the local pip (arm64 Linux wheels). Only
# ACQUIREKIT_AGENT_RUNTIME_MODE=container needs Docker, to build the agent image.
# No local tools at all? Use deploy/scripts/deploy_cloudshell.sh in AWS CloudShell.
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

case "${ACQUIREKIT_AGENT_RUNTIME_MODE:-zip}" in
  zip) ;;
  container)
    if ! command -v docker >/dev/null 2>&1 && ! command -v finch >/dev/null 2>&1; then
      echo "error: ACQUIREKIT_AGENT_RUNTIME_MODE=container needs Docker or Finch. Unset it to use the default zip mode." >&2
      exit 2
    fi
    CONTEXT+=(-c "agentRuntimeMode=container")
    ;;
  *)
    echo "error: ACQUIREKIT_AGENT_RUNTIME_MODE must be zip or container" >&2
    exit 2
    ;;
esac

if [ -n "${ACQUIREKIT_RESERVED_CONCURRENCY:-}" ]; then
  CONTEXT+=(-c "reserved_concurrency=$ACQUIREKIT_RESERVED_CONCURRENCY")
fi
if [ -n "${ACQUIREKIT_RUNTIME_JWT_DISCOVERY_URL:-}" ]; then
  CONTEXT+=(-c "runtime_jwt_discovery_url=$ACQUIREKIT_RUNTIME_JWT_DISCOVERY_URL")
  CONTEXT+=(-c "runtime_jwt_allowed_clients=${ACQUIREKIT_RUNTIME_JWT_ALLOWED_CLIENTS:?set ACQUIREKIT_RUNTIME_JWT_ALLOWED_CLIENTS}")
fi

cd "$ROOT/deploy/cdk"
"$PYTHON" -m pip install --quiet -e "${ROOT}[deploy]"
npx --yes aws-cdk@2 deploy --all --app "\"$PYTHON\" app.py" --require-approval "${ACQUIREKIT_REQUIRE_APPROVAL:-broadening}" "${CONTEXT[@]}" "$@"
