#!/usr/bin/env bash
# Deploy the read-only AcquireKitReadOnlyRole into an ACQUIRED account.
# Run this with credentials for the acquired account.
#
# Usage:
#   PARENT_ACCOUNT_ID=<PARENT_ACCOUNT_ID> \
#   AGENT_ROLE_ARN=arn:aws:iam::<PARENT_ACCOUNT_ID>:role/AcquireKitAgentExecutionRole \
#   EXTERNAL_ID=<EXTERNAL_ID> \
#   deploy/scripts/setup_cross_account_role.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${PARENT_ACCOUNT_ID:?set PARENT_ACCOUNT_ID}"
: "${AGENT_ROLE_ARN:?set AGENT_ROLE_ARN}"
: "${EXTERNAL_ID:?set EXTERNAL_ID}"
STACK_NAME="${STACK_NAME:-AcquireKitReadOnlyRole}"

aws cloudformation deploy \
  --stack-name "$STACK_NAME" \
  --template-file "$ROOT/src/iam/acquired_role.yaml" \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    "ParentAccountId=$PARENT_ACCOUNT_ID" \
    "AgentRoleArn=$AGENT_ROLE_ARN" \
    "ExternalId=$EXTERNAL_ID"

aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --query "Stacks[0].Outputs[?OutputKey=='RoleArn'].OutputValue" \
  --output text
echo "Share the RoleArn above with the parent-account architect. Send the ExternalId separately."
