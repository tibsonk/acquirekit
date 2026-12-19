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
export ACQUIREKIT_AGENT_RUNTIME_ARN=arn:aws:bedrock-agentcore:<region>:<id>:runtime/<name>  # only for `acquirekit agent invoke`
export ACQUIREKIT_BASELINE_PATH=./acquirekit/baselines/
export ACQUIREKIT_OUTPUT_PATH=./outputs/
```

| Variable | Description |
|----------|-------------|
| `ACQUIREKIT_REGION` | AWS region for Bedrock calls. Required for Modules 2 and 4. It picks the inference profile (see below). There is no default. `AWS_REGION` and `AWS_DEFAULT_REGION` are used as fallbacks |
| `ACQUIREKIT_PARENT_ACCOUNT_ID` | The parent (operator) account where AcquireKit runs |
| `ACQUIREKIT_AGENT_RUNTIME_ARN` | ARN of the deployed AgentCore Runtime (the `AgentRuntimeArn` stack output). Used by `acquirekit agent invoke` |
| `ACQUIREKIT_GATEWAY_URL` | Runtime container only. URL of the AgentCore Gateway. The CDK stack sets it |
| `ACQUIREKIT_MODEL_ID` | Optional. Overrides the model or inference profile ID used by Modules 2 and 4 |
| `ACQUIREKIT_MAX_TOKENS` | Optional. Output token cap per Bedrock call (default 16384 for Module 4, 8192 for Module 2) |
| `ACQUIREKIT_GUARDRAIL_ID`, `ACQUIREKIT_GUARDRAIL_VERSION` | Optional. Apply a Bedrock Guardrail to every model call. The version defaults to `DRAFT`; use a numbered version in production |
| `ACQUIREKIT_MAX_ATTEMPTS` | Optional. Retry budget for the AWS calls Discovery makes (default 5, adaptive mode) |
| `ACQUIREKIT_BEDROCK_MAX_ATTEMPTS`, `ACQUIREKIT_BEDROCK_READ_TIMEOUT` | Optional. Retry budget (default 5) and read timeout in seconds (default 120) for the Bedrock client |
| `ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX` | Lambda only. Prefix of the Secrets Manager secrets that hold customer ExternalIds. See "ExternalId in the agent" below |
| `ACQUIREKIT_BASELINE_PATH` | Path to baseline JSON files for comparison |
| `ACQUIREKIT_OUTPUT_PATH` | Directory where module outputs are written |

### Model and region

Modules 2 and 4 call Claude Sonnet 4.6 through a cross-region inference profile, because Anthropic models on Bedrock are not called by the bare model ID. The profile prefix follows `ACQUIREKIT_REGION`:

| Region | Default model ID |
|--------|------------------|
| `us-*`, `ca-*` | `us.anthropic.claude-sonnet-4-6` |
| `eu-*` | `eu.anthropic.claude-sonnet-4-6` |
| `ap-southeast-2`, `-4`, `-6` | `au.anthropic.claude-sonnet-4-6` |
| `ap-northeast-1`, `-3` | `jp.anthropic.claude-sonnet-4-6` |
| any other region | `global.anthropic.claude-sonnet-4-6` |

IDs come from the [Claude Sonnet 4.6 model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-sonnet-4-6.html). Check that the model is enabled for your account. The calling role needs `bedrock:InvokeModel` on the inference profile and on the foundation model in every region the profile routes to. A Service Control Policy that blocks one of those regions makes the call fail. To pin a model, set `ACQUIREKIT_MODEL_ID`. If access is missing, AcquireKit says so and names the model ID it tried.

Data residency: a `us.`, `eu.`, `au.` or `jp.` profile keeps requests inside that geography. A `global.` profile can route anywhere. Run `aws bedrock get-inference-profile` from your source region to see the destinations.

### Prompt injection

Resource names, tags and policy text from the scanned account go into the Claude prompt. AcquireKit wraps that text in `<untrusted_data>` tags and tells the model to treat it as data. For stronger protection, create a Bedrock Guardrail with the prompt-attack filter and set `ACQUIREKIT_GUARDRAIL_ID`.

### Run the agent

`acquirekit agent local` runs the agent flow offline on the bundled sample data (needs no AWS account). After deploying the CDK stacks, `acquirekit agent invoke --prompt "..."` calls the AgentCore Runtime. Install the `agent` extra (`pip install "acquirekit[agent]"`) only to run the agent app itself with `python -m acquirekit.agent.runtime.app`. See the [deployment guide](DEPLOYMENT_AGENT_GUIDE.md).

### ExternalId in the agent

The ExternalId is a shared secret. The agent never receives it as a parameter, because anything the model sees can appear in traces and logs. The agent passes an `account_alias`. The Lambda reads the secret named `<ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX><account_alias>` from Secrets Manager. The secret value is the ExternalId, or JSON with an `external_id` key. The Lambda role needs `secretsmanager:GetSecretValue` on that prefix only. The command-line tools still take `--external-id`.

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
  --baseline ./acquirekit/baselines/security_baseline.json \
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

**Symptom:** `ModuleNotFoundError: No module named 'acquirekit'` or similar import errors.

**Fix:** Make sure you ran `pip install .` inside the activated virtual environment:

```bash
source .venv/bin/activate
pip install .
```

If you are developing and want live changes reflected without reinstalling:

```bash
pip install -e .
```
