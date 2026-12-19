#!/usr/bin/env bash
# Deploy the AcquireKit agent and IAM roles into the parent account.
#
# Usage: ACQUIREKIT_PARENT_ACCOUNT_ID=<PARENT_ACCOUNT_ID> deploy/scripts/deploy_agent.sh
# Needs: python3.11+, the AWS CDK CLI (npx aws-cdk works), and AWS credentials
# for the parent account in the environment.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${ACQUIREKIT_PARENT_ACCOUNT_ID:?set ACQUIREKIT_PARENT_ACCOUNT_ID}"
export ACQUIREKIT_REGION="${ACQUIREKIT_REGION:-us-east-1}"
PYTHON="${PYTHON:-python3}"

"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else "Python 3.11 or newer is required")'

# Lambda dependency layer (Linux wheels, so it works from any host OS).
LAYER="$ROOT/deploy/build/layer"
rm -rf "$LAYER"
mkdir -p "$LAYER/python"
"$PYTHON" -m pip install --quiet --upgrade \
  --target "$LAYER/python" \
  --platform manylinux2014_x86_64 --implementation cp --python-version 3.11 \
  --only-binary=:all: \
  "pydantic>=2.0" "rich>=13.0" "jinja2>=3.1" "networkx>=3.0"

cd "$ROOT/deploy/cdk"
"$PYTHON" -m pip install --quiet -e "$ROOT[deploy]"
npx --yes aws-cdk@2 deploy --all --require-approval broadening "$@"
