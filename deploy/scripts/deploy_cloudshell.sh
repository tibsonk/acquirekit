#!/usr/bin/env bash
# Deploy AcquireKit from AWS CloudShell: a browser tab and nothing installed locally.
#
# In CloudShell (signed in to the PARENT account, in the Region you want):
#   git clone https://github.com/tibsonk/acquirekit.git acquirekit && cd acquirekit
#   ACQUIREKIT_ACQUIRED_ACCOUNT_IDS=<ACQUIRED_ACCOUNT_ID>[,<ACQUIRED_ACCOUNT_ID>...] \
#   deploy/scripts/deploy_cloudshell.sh
#
# What it does: checks the prerequisites, makes a virtual environment in
# ~/.acquirekit-venv, installs AcquireKit with pip, bootstraps CDK when the account and
# Region are not bootstrapped yet, then runs deploy_agent.sh (zip deploy, no Docker).
#
# Options:
#   --check     check the prerequisites and stop (changes nothing)
#   --offline   skip the checks that call AWS (a dry run without credentials; use with --check)
#   --clean     delete build output first (deploy/cdk/cdk.out, deploy/cdk/.agent-package and the
#               pip cache) to free space; it is rebuilt on the next deploy
#   --yes       pass --require-approval never to cdk deploy (no IAM change prompt)
#   -h, --help  show this text
#
# Environment: ACQUIREKIT_ACQUIRED_ACCOUNT_IDS (required). ACQUIREKIT_REGION defaults to the
# CloudShell Region (AWS_REGION). ACQUIREKIT_PARENT_ACCOUNT_ID defaults to the signed-in
# account. The optional variables of deploy_agent.sh are passed through.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VENV="${ACQUIREKIT_VENV:-$HOME/.acquirekit-venv}"
# Measured sizes (MB): virtual environment with aws-cdk-lib ~450, cdk.out ~200, agent zip
# cache ~60, npx and pip caches ~100. CloudShell keeps 1 GB in $HOME, so run with --clean
# when the check fails.
MIN_FREE_MB=850
CLEAN=0
CHECK_ONLY=0
OFFLINE=0
EXTRA=()

die() {
  echo "error: $*" >&2
  exit 2
}

usage() {
  sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=1 ;;
    --offline) OFFLINE=1 ;;
    --clean) CLEAN=1 ;;
    --yes) EXTRA+=(--require-approval never) ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) die "unknown option: $arg (try --help)" ;;
  esac
done

if [ "$CLEAN" -eq 1 ]; then
  rm -rf "$ROOT/deploy/cdk/cdk.out" "$ROOT/deploy/cdk/.agent-package" "$HOME/.cache/pip"
  echo "ok: removed cdk.out, .agent-package and the pip cache"
fi

# --- Python 3.11 or newer ----------------------------------------------------------------
PYTHON_BIN=""
for candidate in python3.13 python3.12 python3.11 python3; do
  if command -v "$candidate" >/dev/null 2>&1 &&
    "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
    PYTHON_BIN="$(command -v "$candidate")"
    break
  fi
done
[ -n "$PYTHON_BIN" ] || die "Python 3.11 or newer not found. In CloudShell run: sudo dnf install -y python3.12"
"$PYTHON_BIN" -c 'import venv, ensurepip' 2>/dev/null ||
  die "Python venv support is missing. In CloudShell run: sudo dnf install -y python3.12"
echo "ok: $("$PYTHON_BIN" --version) at $PYTHON_BIN"

# --- Node.js (for npx aws-cdk), AWS CLI -------------------------------------------------
command -v node >/dev/null 2>&1 || die "Node.js not found (CloudShell has it; elsewhere install Node.js 18 or newer)"
command -v npx >/dev/null 2>&1 || die "npx not found (it ships with Node.js)"
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
[ "$NODE_MAJOR" -ge 18 ] || die "Node.js 18 or newer is required (found $(node --version))"
echo "ok: Node.js $(node --version)"
command -v aws >/dev/null 2>&1 || die "AWS CLI not found (CloudShell has it)"
echo "ok: $(aws --version 2>&1 | head -n 1)"

# --- Repository and disk -----------------------------------------------------------------
if [ ! -f "$ROOT/pyproject.toml" ] || [ ! -f "$ROOT/deploy/cdk/app.py" ]; then
  die "run this from a clone of the AcquireKit repository (looked in $ROOT)"
fi
FREE_MB="$(df -Pm "$HOME" | awk 'NR==2 {print $4}')"
if [ "${FREE_MB:-0}" -lt "$MIN_FREE_MB" ]; then
  die "only ${FREE_MB:-0} MB free in $HOME; $MIN_FREE_MB MB needed. Run again with --clean, or remove old virtual environments and ~/.npm, or use Actions > Delete AWS CloudShell home directory"
fi
echo "ok: ${FREE_MB} MB free in $HOME"

# --- Inputs ------------------------------------------------------------------------------
[ -n "${ACQUIREKIT_ACQUIRED_ACCOUNT_IDS:-}" ] || die "set ACQUIREKIT_ACQUIRED_ACCOUNT_IDS (comma-separated 12-digit account IDs)"
if ! [[ "$ACQUIREKIT_ACQUIRED_ACCOUNT_IDS" =~ ^[0-9]{12}(,[0-9]{12})*$ ]]; then
  die "ACQUIREKIT_ACQUIRED_ACCOUNT_IDS must be 12-digit account IDs separated by commas, no spaces"
fi
export ACQUIREKIT_REGION="${ACQUIREKIT_REGION:-${AWS_REGION:-${AWS_DEFAULT_REGION:-}}}"
[ -n "$ACQUIREKIT_REGION" ] || die "set ACQUIREKIT_REGION (no AWS_REGION in this shell)"
echo "ok: Region $ACQUIREKIT_REGION"

# --- AWS identity and CDK bootstrap ------------------------------------------------------
BOOTSTRAPPED="unknown"
if [ "$OFFLINE" -eq 0 ]; then
  if ! CALLER="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)"; then
    die "no AWS credentials. In CloudShell you are signed in already; elsewhere configure credentials first"
  fi
  if [ -n "${ACQUIREKIT_PARENT_ACCOUNT_ID:-}" ] && [ "$ACQUIREKIT_PARENT_ACCOUNT_ID" != "$CALLER" ]; then
    die "credentials are for account $CALLER but ACQUIREKIT_PARENT_ACCOUNT_ID is $ACQUIREKIT_PARENT_ACCOUNT_ID"
  fi
  export ACQUIREKIT_PARENT_ACCOUNT_ID="$CALLER"
  echo "ok: signed in to parent account $ACQUIREKIT_PARENT_ACCOUNT_ID"
  if aws cloudformation describe-stacks --stack-name CDKToolkit --region "$ACQUIREKIT_REGION" >/dev/null 2>&1; then
    BOOTSTRAPPED="yes"
  else
    BOOTSTRAPPED="no"
  fi
  echo "ok: CDK bootstrap in $ACQUIREKIT_REGION: $BOOTSTRAPPED"
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
  echo "All checks passed. Nothing was changed."
  exit 0
fi
[ "$OFFLINE" -eq 0 ] || die "--offline can only be used with --check"

# --- Install, bootstrap, deploy ----------------------------------------------------------
echo "Installing AcquireKit into $VENV ..."
"$PYTHON_BIN" -m venv "$VENV"
# shellcheck disable=SC1091
source "$VENV/bin/activate"
python -m pip install --quiet --upgrade pip
python -m pip install --quiet --no-cache-dir -e "${ROOT}[deploy]"

if [ "$BOOTSTRAPPED" != "yes" ]; then
  echo "Bootstrapping CDK in aws://$ACQUIREKIT_PARENT_ACCOUNT_ID/$ACQUIREKIT_REGION ..."
  npx --yes aws-cdk@2 bootstrap "aws://$ACQUIREKIT_PARENT_ACCOUNT_ID/$ACQUIREKIT_REGION"
fi

PYTHON=python "$ROOT/deploy/scripts/deploy_agent.sh" ${EXTRA[@]+"${EXTRA[@]}"}
echo "Done. Next: docs/QUICKSTART.md, the step that deploys the read-only role in the acquired account."
