#!/usr/bin/env bash
# Deploy the read-only AcquireKitReadOnlyRole into an ACQUIRED account.
# Run this with credentials for the acquired account.
#
# Usage:
#   PARENT_ACCOUNT_ID=<PARENT_ACCOUNT_ID> \
#   EXTERNAL_ID=<EXTERNAL_ID> \
#   deploy/scripts/setup_cross_account_role.sh
#
# Optional:
#   DISCOVERY_ROLE_ARN   default arn:aws:iam::<PARENT_ACCOUNT_ID>:role/AcquireKitDiscoveryRole
#   TRACKER_ROLE_ARN     default arn:aws:iam::<PARENT_ACCOUNT_ID>:role/AcquireKitTrackerRole;
#                        set to "" to keep the Integration Tracker out
#   PERMISSIONS_BOUNDARY_ARN  managed policy ARN to use as the role's boundary
#   STACK_NAME           default AcquireKitReadOnlyRole
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${PARENT_ACCOUNT_ID:?set PARENT_ACCOUNT_ID}"
: "${EXTERNAL_ID:?set EXTERNAL_ID}"
DISCOVERY_ROLE_ARN="${DISCOVERY_ROLE_ARN:-arn:aws:iam::${PARENT_ACCOUNT_ID}:role/AcquireKitDiscoveryRole}"
TRACKER_ROLE_ARN="${TRACKER_ROLE_ARN-arn:aws:iam::${PARENT_ACCOUNT_ID}:role/AcquireKitTrackerRole}"
PERMISSIONS_BOUNDARY_ARN="${PERMISSIONS_BOUNDARY_ARN:-}"
STACK_NAME="${STACK_NAME:-AcquireKitReadOnlyRole}"

aws cloudformation deploy \
  --stack-name "$STACK_NAME" \
  --template-file "$ROOT/acquirekit/iam/acquired_role.yaml" \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    "ParentAccountId=$PARENT_ACCOUNT_ID" \
    "DiscoveryRoleArn=$DISCOVERY_ROLE_ARN" \
    "TrackerRoleArn=$TRACKER_ROLE_ARN" \
    "PermissionsBoundaryArn=$PERMISSIONS_BOUNDARY_ARN" \
    "ExternalId=$EXTERNAL_ID"

aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --query "Stacks[0].Outputs[?OutputKey=='RoleArn'].OutputValue" \
  --output text
echo "Share the RoleArn above with the parent-account architect. Send the ExternalId separately."
