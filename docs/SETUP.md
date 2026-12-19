# Setup Guide

This guide walks you through installing and running AcquireKit on your local machine. Follow the prerequisite checklist first, then proceed to installation.

---

## Prerequisites

Run each check below and compare your output with the expected results.

### 1. Python 3.11+

```bash
python3 --version
```

**PASS:**
```
Python 3.11.x   (or 3.12.x, 3.13.x)
```

**FAIL:**
```
Python 3.9.7    (version too old)
command not found: python3
```

### 2. AWS CLI

```bash
aws --version
```

**PASS:**
```
aws-cli/2.x.x Python/3.x.x ...
```

**FAIL:**
```
command not found: aws
```

### 3. AWS Credentials Configured

```bash
aws sts get-caller-identity
```

**PASS:**
```json
{
    "UserId": "AROA...:your-session",
    "Account": "123456789012",
    "Arn": "arn:aws:sts::123456789012:assumed-role/YourRole/session"
}
```

**FAIL:**
```
Unable to locate credentials. You can configure credentials by running "aws configure".
```
or
```
An error occurred (ExpiredTokenException) when calling the GetCallerIdentity operation: The security token included in the request is expired
```

### 4. Bedrock Model Access

Verify in the AWS Console:
1. Navigate to **Amazon Bedrock** > **Model access** in your target region (e.g., `us-east-1`)
2. Confirm **Anthropic Claude Sonnet** shows "Access granted"

**PASS:** The model appears with a green "Access granted" badge.

**FAIL:** The model shows "Not available" or "Request access" — follow the on-screen instructions to request access (approval is typically instant for Claude models).

---

## Installation

### Runtime Only

```bash
python -m venv .venv
source .venv/bin/activate
pip install .
```

### With Test / Development Dependencies

```bash
python -m venv .venv
source .venv/bin/activate
pip install ".[dev]"
```

### Verify Installation

```bash
acquirekit-discover --help
```

You should see usage information listing `--target-account`, `--role-arn`, and other flags.

---

## Platform-Specific Notes

### macOS

Install Python via Homebrew if the system Python is too old:

```bash
brew install python@3.11
```

Activate the virtual environment:

```bash
source .venv/bin/activate
```

### Amazon Linux 2 / Cloud Desktop

Python 3.11 may need to be invoked explicitly:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install .
```

If you hit permission errors outside a venv, use the `--user` flag:

```bash
pip install --user .
```

### Windows WSL2

Install Python via apt inside your WSL2 distribution:

```bash
sudo apt update && sudo apt install python3.11 python3.11-venv python3-pip
python3.11 -m venv .venv
source .venv/bin/activate
pip install .
```

Activation is the same as Linux (`source .venv/bin/activate`).

---

## Environment Variables

Configure these before running any module:

```bash
export ACQUIREKIT_REGION=us-east-1
export ACQUIREKIT_PARENT_ACCOUNT_ID=<parent account id>
export ACQUIREKIT_AGENT_ROLE_ARN=arn:aws:iam::<id>:role/AcquireKitAgentExecutionRole
export ACQUIREKIT_MODEL_ID=anthropic.claude-sonnet-4-20250514
export ACQUIREKIT_BASELINE_PATH=./src/baselines/
export ACQUIREKIT_OUTPUT_PATH=./outputs/
```

| Variable | Description |
|----------|-------------|
| `ACQUIREKIT_REGION` | AWS region for Bedrock and API calls |
| `ACQUIREKIT_PARENT_ACCOUNT_ID` | The parent (operator) account where AcquireKit runs |
| `ACQUIREKIT_AGENT_ROLE_ARN` | ARN of the AgentCore execution role in the parent account |
| `ACQUIREKIT_MODEL_ID` | Bedrock model ID for Claude (used by Modules 2 and 4) |
| `ACQUIREKIT_BASELINE_PATH` | Path to baseline JSON files for comparison |
| `ACQUIREKIT_OUTPUT_PATH` | Directory where module outputs are written |

---

## Running Modules

### Module 1: Discovery

```bash
acquirekit-discover \
  --target-account <ACQUIRED_ACCOUNT_ID> \
  --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_ID>:role/AcquireKitReadOnlyRole \
  --external-id <YOUR_EXTERNAL_ID> \
  --output ./outputs/inventory.json
```

### Module 2: Security Assessment

```bash
acquirekit-assess \
  --inventory ./outputs/inventory.json \
  --baseline ./src/baselines/security_baseline.json \
  --output ./outputs/scorecard.json
```

### Module 3: Conflict Detection

```bash
acquirekit-conflicts \
  --acquired-inventory ./outputs/inventory.json \
  --parent-account <PARENT_ACCOUNT_ID> \
  --output ./outputs/conflicts.json
```

### Module 4: Merge Plan Generation

```bash
acquirekit-plan \
  --inventory ./outputs/inventory.json \
  --scorecard ./outputs/scorecard.json \
  --conflicts ./outputs/conflicts.json \
  --output ./outputs/merge_plan.json
```

### Module 5: Integration Tracker

```bash
acquirekit-track \
  --merge-plan ./outputs/merge_plan.json \
  --output ./outputs/tracker_status.json
```

---

## Running Tests

```bash
# Full test suite
make test

# Unit tests only
make test-unit

# Lint (ruff + mypy)
make lint

# Auto-format
make format
```

---

## Troubleshooting

### Expired AWS Credentials

**Symptom:** `ExpiredTokenException` or `Unable to locate credentials` errors.

**Fix:**

```bash
# Check current credentials
aws sts get-caller-identity

# Re-authenticate (pick one)
aws sso login            # AWS SSO
aws configure            # Static access keys (not recommended for production)
```

### Missing Bedrock Model Access

**Symptom:** `AccessDeniedException` when invoking the model.

**Fix:**
1. Open the [Bedrock console](https://console.aws.amazon.com/bedrock/) in the correct region
2. Go to **Model access** > select **Anthropic Claude Sonnet**
3. Click **Request access** and wait for approval
4. Verify: the model status changes to "Access granted"

### Python Version Mismatch

**Symptom:** `SyntaxError` on match statements or type union syntax (`X | Y`), or `requires-python >= 3.11` errors during install.

**Fix:**

```bash
# Use explicit Python 3.11 binary
python3.11 --version

# Or install via pyenv
pyenv install 3.11.9
pyenv local 3.11.9
python -m venv .venv
source .venv/bin/activate
```

### Virtual Environment Activation Issues

**Symptom:** `acquirekit-discover: command not found` after installation.

**Fix:** Ensure you activated the venv before installing:

```bash
# macOS / Linux
source .venv/bin/activate

# Windows WSL2
source .venv/bin/activate

# Fish shell
source .venv/bin/activate.fish

# Verify active venv
which python   # Should point to .venv/bin/python
```

### `ModuleNotFoundError`

**Symptom:** `ModuleNotFoundError: No module named 'src'` or similar import errors.

**Fix:** Make sure you ran `pip install .` inside the activated virtual environment:

```bash
source .venv/bin/activate
pip install .
```

If you are developing and want live changes reflected without reinstalling:

```bash
pip install -e .
```
