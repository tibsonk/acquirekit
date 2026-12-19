# Deployment Agent Guide

For a new agent (AI or person) who will deploy AcquireKit. Every command is a plain shell command. Run commands from the repository root unless noted. Account IDs, ExternalIds and role ARNs below are placeholders (`<PARENT_ACCOUNT_ID>`, `<ACQUIRED_ACCOUNT_ID>`, `<EXTERNAL_ID>`).

Rules for working in this repo are in `AGENTS.md` (repository root). Read its safety rules first.

## 1. Project status

| Module | Built | Tested with moto or mocks | Tested live | Deployed |
|--------|-------|---------------------------|-------------|----------|
| 1. Discovery | Yes | Yes | Yes | Yes (test account) |
| 2. Security posture | Yes | Yes (Bedrock mocked) | Yes | Yes |
| 3. Conflict detection | Yes | Yes | Partly (4 of 7 seeds) | Lambda deployed; Gateway call not tried |
| 4. Merge plan | Yes | Yes (Bedrock mocked) | Yes (CLI) | Lambda deployed; Gateway call not tried |
| 5. Tracker | Yes | Yes | No | Lambda deployed; Gateway call not tried |
| Landing-zone check | Yes | Yes | Yes | Yes |
| CDK stacks and scripts | Yes | Unit tests only | Yes (one deploy, first try) | Yes (test account) |

A first live run has been done. Still go slowly, use a test acquired account, and report what you find.

## 2. What you need

| Need | Detail | Check |
|------|--------|-------|
| Python 3.11 or newer (tested on 3.11 to 3.15) | Runs the CLI, tests and CDK app | `python3 --version` |
| Node.js and the AWS CDK CLI | `npx aws-cdk@2` is enough | `node --version && npx --yes aws-cdk@2 --version` |
| AWS CLI v2 | Credentials and verification | `aws --version` |
| Docker or Finch | **Not needed.** The default deploy builds the agent as a zip with pip. Only `-c agentRuntimeMode=container` needs Docker (with arm64 support: Docker Desktop, or `docker buildx` with QEMU) | `docker --version && docker buildx ls` |
| No local tools | Use AWS CloudShell instead of your own machine (section 6, "Deploy from AWS CloudShell") | A browser tab signed in to the parent account |
| A parent account | Hosts the AgentCore Runtime and Gateway, the Lambda tools and roles | `aws sts get-caller-identity` |
| An acquired test account | Gets the read-only role. Use a non-production account first | |
| Bedrock model access | Claude Sonnet enabled in the Bedrock console of the parent account, in the chosen region | `aws bedrock list-foundation-models --region <REGION> --query "modelSummaries[?contains(modelId,'claude-sonnet')].modelId"` |
| AgentCore in the region | Amazon Bedrock AgentCore must be available in `ACQUIREKIT_REGION` ([regions](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agentcore-regions.html)) | `aws bedrock-agentcore-control list-agent-runtimes --region <REGION>` |
| CloudWatch Transaction Search | Enable once per account to see Runtime spans in CloudWatch ([how](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/observability-configure.html)) | CloudWatch console, Application Signals, Transaction search |
| CDK bootstrap | Once per parent account and region | `npx --yes aws-cdk@2 bootstrap aws://<PARENT_ACCOUNT_ID>/<REGION>` |
| Pillow (optional) | Only for `make diagrams` (needs network once for the AWS icon package) | `python -c "import PIL"` |

The code calls Claude Sonnet 4.6 through a cross-region inference profile chosen from `ACQUIREKIT_REGION` (for example `us.anthropic.claude-sonnet-4-6`). Set `ACQUIREKIT_MODEL_ID` to pin another ID. The role's `InvokeSonnetOnly` statement must allow that profile and the foundation model in every region the profile routes to (see docs/SETUP.md, "Model and region").

## 3. IAM roles

Their definitions live in `acquirekit/iam/` (CloudFormation JSON and YAML, customer and parent reader roles) and `deploy/cdk/stacks/` (CDK). Keep these in step; tests compare them.

| Role | Account | Trust (who may assume) | Permissions | Why |
|------|---------|------------------------|-------------|-----|
| `AcquireKitAgentCoreRuntimeRole` | Parent | `bedrock-agentcore.amazonaws.com` with `aws:SourceAccount` and `aws:SourceArn` (AgentCore resources in this account and region) | Read its code package (zip mode: `s3:GetObject` on the one object) or pull its image (container mode), write its own logs, X-Ray, `cloudwatch:PutMetricData` (namespace `bedrock-agentcore`), `bedrock:InvokeModel*` on the one Claude model and its inference profile, `bedrock:ApplyGuardrail` on the AcquireKit Guardrail, `bedrock-agentcore:InvokeGateway` on the AcquireKit Gateway. No `sts:AssumeRole` | Runs the agent. It cannot reach an acquired account |
| `AcquireKitGatewayRole` | Parent | `bedrock-agentcore.amazonaws.com` with `aws:SourceAccount` and `aws:SourceArn` of `gateway/acquirekit-gateway-*` | `lambda:InvokeFunction` on the six tool functions only | Lets the Gateway call the tools |
| `AcquireKitDiscoveryRole`, `AcquireKitTrackerRole`, `AcquireKitLandingZoneRole` and three more | Parent | `lambda.amazonaws.com` | One role per tool Lambda. Only discovery, tracker and landing-zone may `sts:AssumeRole`, only into `AcquireKitReadOnlyRole` of the listed accounts | The tools do the cross-account work |
| `AcquireKitParentReaderRole` | Parent | The discovery Lambda role | `SecurityAudit` and `ViewOnlyAccess`, plus the Deny statements below | Reads the parent account to build the baseline inventory without write access. Also holds the 14 exact Organizations and Control Tower read actions (no wildcards) for the landing-zone check; deploy it in the Organization management account for that check |
| `AcquireKitReadOnlyRole` | Acquired | every role in `TrustedRoleArns` (the operator role and, for the agent, `AcquireKitDiscoveryRole`, `AcquireKitTrackerRole` and `AcquireKitLandingZoneRole`), only with the matching `sts:ExternalId` (minimum 16 characters) and `aws:PrincipalAccount` = the parent account. Sessions last at most 1 hour | `SecurityAudit` and `ViewOnlyAccess`, plus the Deny statements below | Lets AcquireKit read the acquired account. The customer deploys it and can delete it at any time |

Deny statements on both reader roles (do not weaken them):

- `DenyAllExceptReadOnly`: a `NotAction` Deny. Anything not on the read-only action list is denied, even if a managed policy allows it.
- `DenySensitiveDataReads`: denies `s3:GetObject*`, `ec2:GetPasswordData`, `ec2:GetConsoleOutput`, `ec2:GetConsoleScreenshot`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt` and `lambda:GetFunction`. Reads that could expose secrets or data are blocked. `lambda:GetFunctionConfiguration` stays allowed because Discovery calls it for VPC-attached functions; the collector replaces every environment variable value with `[REDACTED]`.

Because the Deny statements use `NotAction`, test code reads them with `statement.get("Action")`.

## 4. Permissions the deployer needs

You, the person or agent running the commands, need these. Use the least that works and a non-production account.

**Parent account, to run `cdk bootstrap` and `cdk deploy`:**

- Permission to assume the CDK bootstrap roles (`sts:AssumeRole` on `cdk-*` roles of the bootstrap qualifier). With the default bootstrap, deployments run through the bootstrap roles, and the CloudFormation execution role is `AdministratorAccess` unless you bootstrap with `--cloudformation-execution-policies` set to a narrower policy. A narrower policy must cover: `iam:*Role*`, `iam:*RolePolicy*`, `iam:PassRole`, `iam:TagRole`, `lambda:*` (functions, layers, permissions), `bedrock-agentcore:*` on the Runtime, Gateway and targets (create, update, delete, tag, `GetWorkloadAccessToken` setup), `bedrock:CreateGuardrail*`, `bedrock:DeleteGuardrail`, `kms:*` on the project key, `sns:*`, `sqs:*`, `logs:*` and `cloudwatch:*` on AcquireKit resources, `ecr:*` on the CDK asset repository, and `cloudformation:*` on the four stacks.
- Container mode only: Docker access to build the image, and `ecr:GetAuthorizationToken` plus push rights on the bootstrap asset repository (the bootstrap image-publishing role has them). The default zip mode needs only the bootstrap file-publishing role (S3 upload to the bootstrap bucket).
- For first-time bootstrap: permission to create the bootstrap stack, an S3 bucket, an ECR repository and IAM roles.
- `bedrock:ListFoundationModels` for the model check.

**Quotas to check before the first deploy** ([AgentCore quotas](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html)): agents per account (1,000), active session workloads (2,500 to 5,000 by region), code package size (250 MB zipped, 750 MB unzipped, direct code deployment), container image size (2 GB on platform V1), synchronous request timeout (15 minutes, fixed). Lambda concurrency: leave `reserved_concurrency` unset unless the account has headroom, because reserved concurrency is taken from the account limit. A low Bedrock tokens-per-minute quota for the model slows `assess` and `plan`; request an increase if you see throttling.

**Model access:** Anthropic models on Bedrock need model access in the region (Bedrock console, Model access), and the runtime and tool roles call an inference profile, so the profile and the foundation model in every region it routes to must be allowed. The Runtime role and the two Bedrock Lambda roles already allow `arn:aws:bedrock:*::foundation-model/<model>*` and `inference-profile/*<model>*` for the one configured model.

**Acquired account, to create the customer stack:**

- `cloudformation:CreateStack`, `UpdateStack`, `DeleteStack`, `DescribeStacks`, `DescribeStackEvents`, `CreateChangeSet`, `ExecuteChangeSet`, `DescribeChangeSet`, `GetTemplateSummary`.
- `iam:CreateRole`, `DeleteRole`, `GetRole`, `AttachRolePolicy`, `DetachRolePolicy`, `PutRolePolicy`, `DeleteRolePolicy`, `TagRole`, `UpdateAssumeRolePolicy`. The stack uses `CAPABILITY_NAMED_IAM`.

The customer's own administrator normally deploys the acquired-account stack. You then only receive the role ARN.

## 5. Asset locations

| Path | What it is |
|------|------------|
| `acquirekit/iam/acquired_role.yaml`, `acquired_role.json` | Customer CloudFormation template for `AcquireKitReadOnlyRole` (YAML is canonical; JSON is generated and tested equal) |
| `acquirekit/iam/parent_role.json` | CloudFormation template for the parent reader role |
| `deploy/cdk/app.py`, `cdk.json` | CDK app entry point (stacks `AcquireKitStorage`, `AcquireKitIam`, `AcquireKitAgent`, `AcquireKitAgentCore`) |
| `deploy/cdk/stacks/iam_stack.py` | CDK: per-Lambda roles, Gateway role, parent reader role |
| `deploy/cdk/stacks/agent_stack.py` | CDK: six Lambda tools, dependency layer, Guardrail, alarms and SNS topic |
| `deploy/cdk/stacks/agentcore_stack.py` | CDK: AgentCore Gateway, six targets, Runtime and its role |
| `deploy/scripts/deploy_agent.sh` | Builds the Lambda layer and the agent zip with pip and runs `cdk deploy --all` |
| `deploy/scripts/deploy_cloudshell.sh` | Checks prerequisites, installs into a venv, bootstraps CDK if needed and calls `deploy_agent.sh`. For AWS CloudShell |
| `deploy/cdk/stacks/agent_package.py` | Builds the agent zip with pip and `zipfile`: arm64 Linux wheels, reproducible, fails over 250 MB |
| `deploy/scripts/setup_cross_account_role.sh` | Deploys the customer stack in the acquired account |
| `deploy/scripts/run_assessment.sh` | Runs modules 1 to 4 against one acquired account from the CLI |
| `acquirekit/agent/tools/` | One entry per module (also the Lambda handlers). Modules 1 to 3 are packages: `discovery/` (one collector file per AWS service in `collectors/`), `security/` (one rule file per dimension in `rules/`) and `conflicts/` (one analyzer file per conflict family in `analyzers/`) |
| `acquirekit/agent/runtime/` | The agent app for AgentCore Runtime (Strands), pinned requirements and an optional Dockerfile (container mode) |
| `acquirekit/agent/gateway_tools.json` | Gateway tool schemas, generated by `python -m acquirekit.agent.tool_schemas` |
| `acquirekit/agent/lambda_utils.py` | Adapter for the Gateway Lambda event and the S3 hand-over between tools |
| `acquirekit/agent/prompts/` | Claude prompt templates |
| `acquirekit/baselines/` | Security baseline and tracker mapping JSON |
| `acquirekit/outputs/schemas/` | Pydantic models: the contract between modules |
| `acquirekit/outputs/templates/` | Jinja2 Markdown report templates |
| `acquirekit/demo_data/`, `tests/fixtures/` | Sample inventories for the offline demo and tests |
| `examples/sample-output/` | Reports from the offline demo |
| `docs/images/`, `docs/architecture/sources/` | Rendered diagrams and their sources |
| `.dockerignore` | Container mode only: Docker build context for the Runtime image |
| `docs/specs/` | Per-module requirements, design and tasks |
| `.env.example` | Environment variable template |

### What each CDK asset contains

CDK stages every asset under `deploy/cdk/cdk.out/asset.<hash>/`. Each one holds only what it runs. `tests/unit/test_cdk_stacks.py` checks this.

| Asset | Built from | Contains |
|-------|-----------|----------|
| Lambda code (all six tools share it) | `deploy/cdk/stacks/agent_stack.py` (`_CODE_EXCLUDES`) | `acquirekit/` only, without `acquirekit/agent/runtime/`, `acquirekit/demo_data/`, `acquirekit/iam/guard/` and caches. Handlers are `acquirekit.agent.tools.<module>.lambda_handler` |
| Dependency layer | `deploy/cdk/stacks/agent_stack.py` (`LAYER_REQUIREMENTS`) | `python/` with boto3, pydantic, rich, jinja2 and networkx for arm64 |
| Runtime package (default, zip) | `deploy/cdk/stacks/agent_package.py` (`AGENT_FILES`, `acquirekit/agent/runtime/requirements.txt`) | `main.py`, the agent app and the few shared files it imports, plus the pinned dependencies as Python 3.13 arm64 wheels. About 50 MB zipped. Cached in `.agent-package/` under `deploy/cdk` (git-ignored). No tools, tests or docs |
| Runtime image (container mode) | `acquirekit/agent/runtime/Dockerfile`, `.dockerignore`, `IMAGE_CONTEXT` in `deploy/cdk/stacks/agentcore_stack.py` | The same files as the zip. Built only with `-c agentRuntimeMode=container` |

Tests, docs, `site/`, `.git`, `cdk.out` and caches never enter an asset.

## 6. Deploy

Use a throwaway shell and never put credentials or the ExternalId into files in the repo.

**Step 1. Install and test (no AWS needed).**

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,deploy]"   # dev includes the agent extra
make check
make demo
```

Expect `make check` to pass and `make demo` to write 12 files to `./demo-output/`. `acquirekit agent local` runs the agent flow offline.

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

Read the IAM changes. Stop if you see any Allow beyond section 3. Pass `-c acquired_account_ids=<ID>[,<ID>]` (required). Optional context values: `-c reserved_concurrency=<n>`, `-c log_retention_days=<n>`, `-c runtime_jwt_discovery_url=<url> -c runtime_jwt_allowed_clients=<id>[,<id>]` (require a JWT, for example from Cognito, to invoke the agent instead of IAM).

**Step 6. Deploy the parent stacks.**

```bash
deploy/scripts/deploy_agent.sh
```

It builds the Lambda layer and the agent zip with the local pip (no Docker), and runs `cdk deploy --all --require-approval broadening`. Note the outputs `DiscoveryRoleArn`, `TrackerRoleArn`, `ParentReaderRoleArn`, `OutputBucketName`, `AgentRuntimeArn` and `GatewayUrl`.

**Runtime modes.** The agent ships as an AgentCore direct code deployment package by default (`agentRuntimeMode=zip`): `agent_package.py` runs `pip install --platform manylinux2014_aarch64 --python-version 3.13 --only-binary=:all:` for the pinned set in `acquirekit/agent/runtime/requirements.txt`, adds the agent code and `main.py`, and writes a reproducible zip (files 644, scripts 755, no `__pycache__`). CDK uploads it to the bootstrap bucket and the Runtime uses `CodeConfiguration` with `PYTHON_3_13` and the entry point `opentelemetry-instrument main.py`. The build fails if the zip is over 250 MB or unzips to over 750 MB. For the container instead, set `ACQUIREKIT_AGENT_RUNTIME_MODE=container` (or pass `-c agentRuntimeMode=container` to `cdk`); that needs Docker and builds the arm64 image from the Dockerfile. Switching mode replaces the Runtime's artifact; it does not change the role, Gateway or tools except that the role's image pull statement becomes the code read statement.

### Deploy from AWS CloudShell

Nothing is installed on your computer. CloudShell has Python, Node.js, git and the AWS CLI, and it signs you in with the console identity.

1. Sign in to the **parent** account in the Region you want, and open CloudShell (the terminal icon in the console toolbar).
2. Python 3.11 or newer is needed. If `python3 --version` is older, run `sudo dnf install -y python3.12`.
3. Clone and run:

```bash
git clone <REPOSITORY_URL> acquirekit && cd acquirekit
export ACQUIREKIT_ACQUIRED_ACCOUNT_IDS=<ACQUIRED_ACCOUNT_ID>   # comma-separated for several
deploy/scripts/deploy_cloudshell.sh --check     # prerequisites only, changes nothing
deploy/scripts/deploy_cloudshell.sh             # install, bootstrap if needed, deploy
```

The script makes a venv in `~/.acquirekit-venv`, runs `pip install -e ".[deploy]"`, checks for the `CDKToolkit` stack and runs `npx aws-cdk@2 bootstrap` when it is missing, then calls `deploy_agent.sh`. It stops with a plain message when Python, Node.js, the AWS CLI, 850 MB of free space in `$HOME`, credentials or the inputs are missing. `--yes` skips the IAM-change approval prompt. `--clean` deletes `deploy/cdk/cdk.out`, `deploy/cdk/.agent-package` and the pip cache first, which frees about 250 MB. CloudShell's default `python3` is 3.9: run `sudo dnf install -y python3.12` first. The CloudShell identity needs the permissions in section 4. CloudShell keeps `$HOME` (1 GB) between sessions and deletes inactive sessions' other files; re-run the script after a restart.

```text
 browser ─> CloudShell ─ git clone ─> venv (pip install) ─> npx aws-cdk bootstrap / deploy
                                         │                        │
                                         └─ pip (arm64 wheels) ─> agent zip + Lambda layer ─> CDK bootstrap bucket ─> AgentCore Runtime
```

**Step 7. Create the customer stack in the acquired account.** Use credentials for the acquired account (not the parent). Generate an ExternalId of at least 16 characters and keep it out of files:

```bash
export EXTERNAL_ID="$(openssl rand -hex 16)"
export PARENT_ACCOUNT_ID="$ACQUIREKIT_PARENT_ACCOUNT_ID"
# The role trusts a list (TrustedRoleArns). By default: the three Lambda roles. Add your own
# operator role to scan from the CLI too:
export OPERATOR_ROLE_ARN="<PARENT_OPERATOR_ROLE_ARN>"   # optional
export DISCOVERY_ROLE_ARN="arn:aws:iam::${PARENT_ACCOUNT_ID}:role/AcquireKitDiscoveryRole"
export TRACKER_ROLE_ARN="arn:aws:iam::${PARENT_ACCOUNT_ID}:role/AcquireKitTrackerRole"
export LANDING_ZONE_ROLE_ARN="arn:aws:iam::${PARENT_ACCOUNT_ID}:role/AcquireKitLandingZoneRole"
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
2. Stacks exist: `aws cloudformation describe-stacks --stack-name AcquireKitIam --query "Stacks[0].StackStatus"` and the same for `AcquireKitStorage`, `AcquireKitAgent` and `AcquireKitAgentCore`. Expect `CREATE_COMPLETE` or `UPDATE_COMPLETE`.
   AgentCore resources are `READY`: `aws bedrock-agentcore-control list-agent-runtimes --region "$ACQUIREKIT_REGION"` and `aws bedrock-agentcore-control list-gateways --region "$ACQUIREKIT_REGION"`.
   Confirm the Runtime role cannot assume into an acquired account: `aws iam simulate-principal-policy --policy-source-arn arn:aws:iam::<PARENT_ACCOUNT_ID>:role/AcquireKitAgentCoreRuntimeRole --action-names sts:AssumeRole --resource-arns arn:aws:iam::<ACQUIRED_ACCOUNT_ID>:role/AcquireKitReadOnlyRole` must show `implicitDeny`.
3. Role assumption (parent credentials):

   ```bash
   aws sts assume-role --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_ID>:role/AcquireKitReadOnlyRole \
     --role-session-name verify --external-id "$EXTERNAL_ID" --query "AssumedRoleUser.Arn"
   ```

   This works only if your caller is the discovery or tracker Lambda role. A person's own credentials are rejected by the trust policy; that is correct. To test as the role, use the Lambda or run the CLI in step 4.
4. First read-only run:

   ```bash
   acquirekit discover --target-account <ACQUIRED_ACCOUNT_ID> \
     --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_ID>:role/AcquireKitReadOnlyRole \
     --external-id "$EXTERNAL_ID" --output-dir ./outputs/first-run --no-cost
   ```

   Expected: `./outputs/first-run/inventory.json` and `inventory.md`, with a resource count per service and a list of warnings for APIs the role could not read. Missing permissions are warnings, not crashes.
5. Optional full chain (needs a parent inventory JSON and Bedrock access): `acquirekit assess`, `acquirekit conflicts`, `acquirekit plan`. See `docs/QUICKSTART.md`.
6. Agent: `export ACQUIREKIT_AGENT_RUNTIME_ARN=<AgentRuntimeArn output>` and run `acquirekit agent invoke --prompt "List your tools and what each one does."`. The reply must name the six tools (discovery, security, conflicts, landing-zone, merge-plan, tracker). Then ask for a discovery of `<ACQUIRED_ACCOUNT_ID>` with the alias from step 8. Logs: log group `/aws/bedrock-agentcore/runtimes/<runtime id>-DEFAULT`; the Gateway and tool logs are in `/aws/lambda/...` (names in the `AcquireKitAgent` stack). Alarms notify the `AlarmTopicArn` SNS topic; subscribe an address to it.
   The Runtime log groups are created by AgentCore with default CloudWatch Logs encryption. To use the project key: `aws logs associate-kms-key --log-group-name <name> --kms-key-id <OutputKeyArn>` (the key policy already allows CloudWatch Logs).
7. Read-only proof: CloudTrail in the acquired account shows only `Get*`, `List*` and `Describe*` calls from the role session,. Any write call from AcquireKit is a bug; stop and report it.

## 8. Roll back

```bash
# Parent account: remove the Runtime, Gateway, Lambda tools and roles.
# The outputs bucket, its key and the log groups are retained on purpose.
cd deploy/cdk && npx --yes aws-cdk@2 destroy --all -c acquired_account_ids=<ID>; cd ../..

# Acquired account: remove the customer stack (and with it the read-only role).
aws cloudformation delete-stack --stack-name AcquireKitReadOnlyRole
aws cloudformation wait stack-delete-complete --stack-name AcquireKitReadOnlyRole
```

To roll back one change instead of everything, redeploy the previous commit (`git checkout <tag>` then `deploy/scripts/deploy_agent.sh`). AgentCore Runtime keeps versions: to point traffic back without a deploy, update the `DEFAULT` endpoint to an earlier version with `aws bedrock-agentcore-control update-agent-runtime-endpoint`. The CDK bootstrap stack stays; remove it only if nothing else uses it. Delete local `outputs/` and any saved ExternalId. Deleting the customer stack revokes all access at once.

## 9. Environment variables

From `.env.example`:

| Variable | Meaning | Default or example |
|----------|---------|--------------------|
| `ACQUIREKIT_REGION` | Region for Bedrock, STS and the CDK deploy | `us-east-1` |
| `ACQUIREKIT_PARENT_ACCOUNT_ID` | 12-digit parent account ID (CDK deploy) | `111111111111` (placeholder) |
| `ACQUIREKIT_AGENT_RUNTIME_ARN` | Runtime ARN for `acquirekit agent invoke` | `AgentRuntimeArn` stack output |
| `ACQUIREKIT_GATEWAY_URL` | Runtime container: Gateway URL | set by the CDK stack |
| `ACQUIREKIT_MODEL_ID` | Bedrock model or inference profile for modules 2 and 4 | regional profile of `anthropic.claude-sonnet-4-6` |
| `ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX` | Lambda only: prefix of the Secrets Manager secrets that hold ExternalIds | `acquirekit/external-id/` |
| `ACQUIREKIT_BASELINE_PATH` | Directory of baseline JSON files | `./acquirekit/baselines/` |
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

## Migration runbook (after the deploy)

`acquirekit runbook` is a CLI tool. It needs no deployed resource, no role and no AWS call, and it is not an agent tool. Give it the files the landing-zone check wrote (`organization_snapshot.json`, `account_state.json`, `landing_zone_report.json`) and the inventories. It writes the mapping and the runbook for the account owner's administrators to run. An agent must never run the commands it prints. See [Mapping and runbook](architecture/runbook.md).

## 11. Open items

- A live test has run: CLI scenarios S1, S2, S4 and S7 passed, S5 and S6 are partial, S3 was not run. The deployed agent ran discovery and the landing-zone check. Calls inside the Lambdas and the agent are not counted in the cost figure.
- Live Bedrock calls work with Claude Sonnet 4.6. Merge plan JSON often comes wrapped in a code fence (the parser accepts it), and the output token caps are now 16,384 (plan) and 8,192 (assess).
- Discovery runs as one Lambda invocation of up to 900 seconds. Scan fewer regions per call if a scan times out.
- Repository URLs contain `<OWNER>` placeholders. Replace them before you publish a fork; `make publish-check` fails while one is left.
- Proven live: the AgentCore stack deploys (first deploy about 10 minutes), the Runtime starts from the zip (zip runtime), the Runtime role's trust conditions work, and the Gateway invoked the three tools tried (discovery, security, landing-zone) over SigV4. The Runtime MCP client timeout is 900 s, because the security tool takes about a minute.
- Not proven: the Gateway alarm dimension, the container runtime mode (`-c agentRuntimeMode=container`; Docker was not available), the JWT option, and the merge-plan, conflicts and tracker tools through the Gateway. See `docs/architecture/agentcore.md`.
- The diagrams use the icon set bundled in the `diagrams` package. Refresh it against the current AWS Architecture Icons when you update the package.
