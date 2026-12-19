# Deployment Agent Guide

For a new agent (AI or person) who will deploy AcquireKit. Every command is a plain shell command. Run commands from the repository root unless noted. Account IDs, ExternalIds and role ARNs below are placeholders (`<PARENT_ACCOUNT_ID>`, `<ACQUIRED_ACCOUNT_ID>`, `<EXTERNAL_ID>`).

Rules for working in this repo are in `AGENTS.md` (repository root). Read its safety rules first.

## 1. Project status

| Module | Built | Tested with moto or mocks | Tested live | Deployed |
|--------|-------|---------------------------|-------------|----------|
| 1. Discovery | Yes | Yes | No | No |
| 2. Security posture | Yes | Yes (Bedrock mocked) | No | No |
| 3. Conflict detection | Yes | Yes | No (pure computation) | No |
| 4. Merge plan | Yes | Yes (Bedrock mocked) | No | No |
| 5. Tracker | Yes | Yes | No | No |
| CDK stacks and scripts | Yes | Unit tests only | No | No |

Your first live run is the first one anyone has done. Go slowly, use a test acquired account, and report what you find.

## 2. What you need

| Need | Detail | Check |
|------|--------|-------|
| Python 3.11 or newer (tested on 3.11 to 3.15) | Runs the CLI, tests and CDK app | `python3 --version` |
| Node.js and the AWS CDK CLI | `npx aws-cdk@2` is enough | `node --version && npx --yes aws-cdk@2 --version` |
| AWS CLI v2 | Credentials and verification | `aws --version` |
| Docker (optional) | Only for the dev container | `docker --version` |
| A parent account | Hosts the agent, Lambda tools and roles | `aws sts get-caller-identity` |
| An acquired test account | Gets the read-only role. Use a non-production account first | |
| Bedrock model access | Claude Sonnet enabled in the Bedrock console of the parent account, in the chosen region | `aws bedrock list-foundation-models --region <REGION> --query "modelSummaries[?contains(modelId,'claude-sonnet')].modelId"` |
| CDK bootstrap | Once per parent account and region | `npx --yes aws-cdk@2 bootstrap aws://<PARENT_ACCOUNT_ID>/<REGION>` |
| Graphviz (optional) | Only for `make diagrams` | `dot -V` |

The code calls Claude Sonnet 4.6 through a cross-region inference profile chosen from `ACQUIREKIT_REGION` (for example `us.anthropic.claude-sonnet-4-6`). Set `ACQUIREKIT_MODEL_ID` to pin another ID. The role's `InvokeSonnetOnly` statement must allow that profile and the foundation model in every region the profile routes to (see docs/SETUP.md, "Model and region").

## 3. IAM roles

Three roles. Their definitions live in `src/iam/` (CloudFormation JSON and YAML) and `deploy/cdk/stacks/iam_stack.py` (CDK). Keep these in step; tests compare them.

| Role | Account | Trust (who may assume) | Permissions | Why |
|------|---------|------------------------|-------------|-----|
| `AcquireKitAgentExecutionRole` | Parent | `bedrock.amazonaws.com` with `aws:SourceAccount` = the parent account | `bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream` on the configured Claude model only. No `sts:AssumeRole` | Bedrock agent resource role. Left for the AgentCore port; the per-module Lambda roles do the cross-account work |
| `AcquireKitParentReaderRole` | Parent | The discovery Lambda role | `SecurityAudit` and `ViewOnlyAccess`, plus the Deny statements below | Reads the parent account to build the baseline inventory without write access |
| `AcquireKitReadOnlyRole` | Acquired | `AcquireKitDiscoveryRole` and `AcquireKitTrackerRole` (the Lambda roles), only with the matching `sts:ExternalId` (minimum 16 characters) and `aws:PrincipalAccount` = the parent account. Sessions last at most 1 hour | `SecurityAudit` and `ViewOnlyAccess`, plus the Deny statements below | Lets AcquireKit read the acquired account. The customer deploys it and can delete it at any time |

Deny statements on both reader roles (do not weaken them):

- `DenyAllExceptReadOnly`: a `NotAction` Deny. Anything not on the read-only action list is denied, even if a managed policy allows it.
- `DenySensitiveDataReads`: denies `s3:GetObject*`, `ec2:GetPasswordData`, `ec2:GetConsoleOutput`, `ec2:GetConsoleScreenshot`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt` and `lambda:GetFunction`. Reads that could expose secrets or data are blocked.

Because the Deny statements use `NotAction`, test code reads them with `statement.get("Action")`.

## 4. Permissions the deployer needs

You, the person or agent running the commands, need these. Use the least that works and a non-production account.

**Parent account, to run `cdk bootstrap` and `cdk deploy`:**

- Permission to assume the CDK bootstrap roles (`sts:AssumeRole` on `cdk-*` roles of the bootstrap qualifier). With the default bootstrap, deployments run through the bootstrap roles, and the CloudFormation execution role is `AdministratorAccess` unless you bootstrap with `--cloudformation-execution-policies` set to a narrower policy. A narrower policy must cover: `iam:*Role*`, `iam:*RolePolicy*`, `iam:PassRole`, `iam:TagRole`, `lambda:*` (functions, layers, permissions), `bedrock:CreateAgent`, `bedrock:UpdateAgent`, `bedrock:DeleteAgent`, `bedrock:PrepareAgent`, `bedrock:CreateAgentActionGroup`, `bedrock:TagResource`, and `cloudformation:*` on the two stacks.
- For first-time bootstrap: permission to create the bootstrap stack, an S3 bucket, an ECR repository and IAM roles.
- `bedrock:ListFoundationModels` for the model check.

**Acquired account, to create the customer stack:**

- `cloudformation:CreateStack`, `UpdateStack`, `DeleteStack`, `DescribeStacks`, `DescribeStackEvents`, `CreateChangeSet`, `ExecuteChangeSet`, `DescribeChangeSet`, `GetTemplateSummary`.
- `iam:CreateRole`, `DeleteRole`, `GetRole`, `AttachRolePolicy`, `DetachRolePolicy`, `PutRolePolicy`, `DeleteRolePolicy`, `TagRole`, `UpdateAssumeRolePolicy`. The stack uses `CAPABILITY_NAMED_IAM`.

The customer's own administrator normally deploys the acquired-account stack. You then only receive the role ARN.

## 5. Asset locations

| Path | What it is |
|------|------------|
| `src/iam/acquired_role.yaml`, `acquired_role.json` | Customer CloudFormation template for `AcquireKitReadOnlyRole` (YAML is canonical; JSON is generated and tested equal) |
| `src/iam/parent_role.json` | CloudFormation template for the parent reader role |
| `src/iam/agent_execution_role.json` | CloudFormation template for the agent execution role |
| `deploy/cdk/app.py`, `cdk.json` | CDK app entry point (stacks `AcquireKitIam`, `AcquireKitAgent`) |
| `deploy/cdk/stacks/iam_stack.py` | CDK: agent execution role and parent reader role |
| `deploy/cdk/stacks/agent_stack.py` | CDK: five Lambda tools, dependency layer, Bedrock agent |
| `deploy/scripts/deploy_agent.sh` | Builds the Lambda layer and runs `cdk deploy --all` |
| `deploy/scripts/setup_cross_account_role.sh` | Deploys the customer stack in the acquired account |
| `deploy/scripts/run_assessment.sh` | Runs modules 1 to 4 against one acquired account from the CLI |
| `src/agent/tools/` | One file per module (also Lambda handlers) |
| `src/agent/agent_config.json` | Bedrock agent definition and action groups |
| `src/agent/prompts/` | Claude prompt templates |
| `src/baselines/` | Security baseline and tracker mapping JSON |
| `src/outputs/schemas/` | Pydantic models: the contract between modules |
| `src/outputs/templates/` | Jinja2 Markdown report templates |
| `src/demo_data/`, `tests/fixtures/` | Sample inventories for the offline demo and tests |
| `examples/sample-output/` | Reports from the offline demo |
| `docs/images/`, `docs/architecture/src/` | Rendered diagrams and their sources |
| `docs/specs/` | Per-module requirements, design and tasks |
| `.env.example` | Environment variable template |

## 6. Deploy

Use a throwaway shell and never put credentials or the ExternalId into files in the repo.

**Step 1. Install and test (no AWS needed).**

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,deploy]"
make check
make demo
```

Expect `make check` to pass and `make demo` to write 12 files to `./demo-output/`.

**Step 2. Set variables.**

```bash
cp .env.example .env     # edit the values; .env is git-ignored
set -a; source .env; set +a
echo "$ACQUIREKIT_PARENT_ACCOUNT_ID" "$ACQUIREKIT_REGION"
```

**Step 3. Confirm who you are (parent account).**

```bash
aws sts get-caller-identity
```

The `Account` field must equal `ACQUIREKIT_PARENT_ACCOUNT_ID`. If not, stop.

**Step 4. Bootstrap CDK, once.**

```bash
npx --yes aws-cdk@2 bootstrap "aws://$ACQUIREKIT_PARENT_ACCOUNT_ID/$ACQUIREKIT_REGION"
```

**Step 5. Preview the parent stacks.**

```bash
cd deploy/cdk && npx --yes aws-cdk@2 diff --all; cd ../..
```

Read the IAM changes. Stop if you see any Allow beyond section 3.

**Step 6. Deploy the parent stacks.**

```bash
deploy/scripts/deploy_agent.sh
```

It builds the Lambda layer and runs `cdk deploy --all --require-approval broadening`. Note the outputs `DiscoveryRoleArn`, `TrackerRoleArn`, `ParentReaderRoleArn` and `OutputBucketName`.

**Step 7. Create the customer stack in the acquired account.** Use credentials for the acquired account (not the parent). Generate an ExternalId of at least 16 characters and keep it out of files:

```bash
export EXTERNAL_ID="$(openssl rand -hex 16)"
export PARENT_ACCOUNT_ID="$ACQUIREKIT_PARENT_ACCOUNT_ID"
export DISCOVERY_ROLE_ARN="arn:aws:iam::${PARENT_ACCOUNT_ID}:role/AcquireKitDiscoveryRole"
export TRACKER_ROLE_ARN="arn:aws:iam::${PARENT_ACCOUNT_ID}:role/AcquireKitTrackerRole"
aws sts get-caller-identity          # Account must be <ACQUIRED_ACCOUNT_ID>
deploy/scripts/setup_cross_account_role.sh
```

The script prints the `RoleArn`. Share the ExternalId with the parent-side operator through a separate channel.

**Step 8. Store the ExternalId for the agent (parent account).** The agent never receives the ExternalId as a parameter. The Lambdas read it from Secrets Manager by account alias. The secret name is `<prefix><alias>`, where `<prefix>` is the Lambda environment variable `ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX`:

```bash
aws secretsmanager create-secret --name "acquirekit/external-id/<ACCOUNT_ALIAS>" \
  --secret-string "$EXTERNAL_ID"
```

With the prefix `acquirekit/external-id/`, the agent calls `run_discovery` with `account_alias=<ACCOUNT_ALIAS>`. The Lambda role needs `secretsmanager:GetSecretValue` on that prefix only.

## 7. Verify

1. Parent identity: `aws sts get-caller-identity` shows the parent account.
2. Stacks exist: `aws cloudformation describe-stacks --stack-name AcquireKitIam --query "Stacks[0].StackStatus"` and the same for `AcquireKitAgent`. Expect `CREATE_COMPLETE` or `UPDATE_COMPLETE`.
3. Role assumption (parent credentials):

   ```bash
   aws sts assume-role --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_ID>:role/AcquireKitReadOnlyRole \
     --role-session-name verify --external-id "$EXTERNAL_ID" --query "AssumedRoleUser.Arn"
   ```

   This works only if your caller is the agent execution role. A person's own credentials are rejected by the trust policy; that is correct. To test as the role, use the Lambda or run the CLI in step 4.
4. First read-only run:

   ```bash
   acquirekit discover --target-account <ACQUIRED_ACCOUNT_ID> \
     --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_ID>:role/AcquireKitReadOnlyRole \
     --external-id "$EXTERNAL_ID" --output-dir ./outputs/first-run --no-cost
   ```

   Expected: `./outputs/first-run/inventory.json` and `inventory.md`, with a resource count per service and a list of warnings for APIs the role could not read. Missing permissions are warnings, not crashes.
5. Optional full chain (needs a parent inventory JSON and Bedrock access): `acquirekit assess`, `acquirekit conflicts`, `acquirekit plan`. See `docs/QUICKSTART.md`.
6. Read-only proof: CloudTrail in the acquired account shows only `Get*`, `List*` and `Describe*` calls from the role session,. Any write call from AcquireKit is a bug; stop and report it.

## 8. Roll back

```bash
# Parent account: remove the agent, Lambda tools and roles.
cd deploy/cdk && npx --yes aws-cdk@2 destroy --all; cd ../..

# Acquired account: remove the customer stack (and with it the read-only role).
aws cloudformation delete-stack --stack-name AcquireKitReadOnlyRole
aws cloudformation wait stack-delete-complete --stack-name AcquireKitReadOnlyRole
```

The CDK bootstrap stack stays; remove it only if nothing else uses it. Delete local `outputs/` and any saved ExternalId. Deleting the customer stack revokes all access at once.

## 9. Environment variables

From `.env.example`:

| Variable | Meaning | Default or example |
|----------|---------|--------------------|
| `ACQUIREKIT_REGION` | Region for Bedrock, STS and the CDK deploy | `us-east-1` |
| `ACQUIREKIT_PARENT_ACCOUNT_ID` | 12-digit parent account ID (CDK deploy) | `111111111111` (placeholder) |
| `ACQUIREKIT_AGENT_ROLE_ARN` | Agent execution role ARN | `arn:aws:iam::<PARENT_ACCOUNT_ID>:role/AcquireKitAgentExecutionRole` |
| `ACQUIREKIT_MODEL_ID` | Bedrock model or inference profile for modules 2 and 4 | regional profile of `anthropic.claude-sonnet-4-6` |
| `ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX` | Lambda only: prefix of the Secrets Manager secrets that hold ExternalIds | `acquirekit/external-id/` |
| `ACQUIREKIT_BASELINE_PATH` | Directory of baseline JSON files | `./src/baselines/` |
| `ACQUIREKIT_OUTPUT_PATH` | Default report directory | `./outputs/` |
| `ACQUIREKIT_LAYER_DIR` | Optional: Lambda layer directory for the CDK stack | unset |

`EXTERNAL_ID` is not stored in `.env`. Pass it per run.

## 10. Safety rules

- AcquireKit is read-only. Never edit the IAM Deny lists (`DenyAllExceptReadOnly`, `DenySensitiveDataReads`) to widen access, in templates or in CDK.
- Never add write or secret-read permissions to a role to make a scan "work". Report the missing read permission instead.
- Do not run a deploy against a production account without a person's approval.
- Keep ExternalIds, credentials and real account IDs out of files, commits, tickets and reports.
- Reports leave the account boundary; raw account data does not.
- If a check fails, stop and report. Do not skip a failing check.

## 11. Open items

- No live AWS test has ever been run (all modules, CDK and scripts).
- No live Bedrock call has been made. Model access, the inference profile and the response format are unverified.
- The Python package is still named `src` (`import src...`). Rename it to `acquirekit` before any PyPI release.
- Repository URLs contain `<OWNER>` placeholders. Replace them before publishing.
- The Bedrock agent definition (`src/agent/agent_config.json`) has not been validated by a real `PrepareAgent` call.
- The diagrams use the icon set bundled in the `diagrams` package. Refresh it against the current AWS Architecture Icons when you update the package.
