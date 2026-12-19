#!/usr/bin/env bash
# Run Modules 1-4 end to end from the command line against one acquired account.
#
# Usage:
#   TARGET_ACCOUNT=<ACQUIRED_ACCOUNT_ID> \
#   ROLE_ARN=arn:aws:iam::<ACQUIRED_ACCOUNT_ID>:role/AcquireKitReadOnlyRole \
#   EXTERNAL_ID=<EXTERNAL_ID> \
#   PARENT_INVENTORY=path/to/parent_inventory.json \
#   PARENT_ACCOUNT_ID=<PARENT_ACCOUNT_ID> \
#   deploy/scripts/run_assessment.sh
# Set SKIP_PLAN=1 to stop before Module 4 (it calls Bedrock).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${TARGET_ACCOUNT:?set TARGET_ACCOUNT}"
: "${ROLE_ARN:?set ROLE_ARN}"
: "${EXTERNAL_ID:?set EXTERNAL_ID}"
: "${PARENT_INVENTORY:?set PARENT_INVENTORY}"
: "${PARENT_ACCOUNT_ID:?set PARENT_ACCOUNT_ID}"
OUT="${OUTPUT_DIR:-$ROOT/outputs/$TARGET_ACCOUNT}"
PYTHON="${PYTHON:-python3}"
BASELINE="${SECURITY_BASELINE:-$ROOT/acquirekit/baselines/security_baseline.json}"

cd "$ROOT"
mkdir -p "$OUT"

echo "[1/4] Discovery"
"$PYTHON" -m acquirekit.agent.tools.discovery \
  --target-account "$TARGET_ACCOUNT" --role-arn "$ROLE_ARN" \
  --external-id "$EXTERNAL_ID" --output-dir "$OUT"

echo "[2/4] Security posture"
"$PYTHON" -m acquirekit.agent.tools.security \
  --inventory "$OUT/inventory.json" --baseline "$BASELINE" --output-dir "$OUT"

echo "[3/4] Conflict detection"
"$PYTHON" -m acquirekit.agent.tools.conflicts \
  --acquired "$OUT/inventory.json" --parent "$PARENT_INVENTORY" --output-dir "$OUT"

if [ "${SKIP_PLAN:-0}" = "1" ]; then
  echo "Skipping merge plan (SKIP_PLAN=1)"
  exit 0
fi

echo "[4/4] Merge plan"
"$PYTHON" -m acquirekit.agent.tools.merge_plan \
  --inventory "$OUT/inventory.json" --conflicts "$OUT/conflict_report.json" \
  --parent-account-id "$PARENT_ACCOUNT_ID" --output-dir "$OUT"
