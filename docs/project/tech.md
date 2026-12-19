# AcquireKit Tech Stack

## Runtime and Language
- **Python 3.11+** with type hints required on all functions
- **Pydantic v2** for all input/output schemas — every module's output must be a typed model

## AI / Agent Platform
- **Amazon Bedrock AgentCore** hosts the agent: the Runtime runs the container in `acquirekit/agent/runtime/` (Strands Agents SDK, `bedrock-agentcore` SDK), and the Gateway exposes the six Lambda tools as MCP tools with IAM (SigV4) auth. See docs/architecture/agentcore.md
- **Claude Sonnet on Bedrock** for Module 4 (merge plan generation) and Module 2 (assessment reasoning)
  - Default model: Claude Sonnet 4.6 via a cross-region inference profile (`<us|eu|au|jp|global>.anthropic.claude-sonnet-4-6`), chosen from `ACQUIREKIT_REGION`. `ACQUIREKIT_MODEL_ID` overrides it. See docs/SETUP.md.
  - Use `bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream`
- Agent system prompt enforces read-only behavior at the model layer

## AWS SDK
- **boto3 >= 1.34.0** and **botocore >= 1.34.0**
- All AWS API calls flow through a common session manager that handles `sts:AssumeRole` with ExternalId
- STS sessions are limited to 1 hour; the agent re-assumes as needed

## Core Python Dependencies
```
boto3>=1.34.0
botocore>=1.34.0
pydantic>=2.0
rich>=13.0          # CLI output formatting
jinja2>=3.1         # Markdown report templates
networkx>=3.0       # Dependency graphing for merge plan
ipaddress           # stdlib, for CIDR overlap calculations
```

## AWS Services Used (Read-Only)
| Category | Services |
|----------|----------|
| Discovery | Config, Resource Explorer, Organizations, EC2, S3, RDS, IAM, Lambda, ECS, CloudFormation |
| Security | IAM Access Analyzer, Security Hub, GuardDuty, Trusted Advisor |
| Monitoring | CloudTrail, CloudWatch |
| Cost | Cost Explorer |
| Identity | STS (AssumeRole only) |
| AI | Bedrock, AgentCore |

## IAM Posture
- **Cross-account role** in acquired account: `AcquireKitReadOnlyRole`
  - Uses `SecurityAudit` + `ViewOnlyAccess` managed policies
  - Inline policy with explicit `Deny` on all mutating actions (iam:Create*, ec2:Run*, s3:Put*, rds:Delete*, etc.)
  - Trust policy requires ExternalId
- **AgentCore Runtime role** in parent account: `AcquireKitAgentCoreRuntimeRole`
  - Trusted by `bedrock-agentcore.amazonaws.com` (with `aws:SourceAccount` and `aws:SourceArn`)
  - Invokes the one Claude model, the Guardrail and the Gateway. No `sts:AssumeRole`
- **Gateway role**: `AcquireKitGatewayRole` invokes only the six tool Lambdas
- **Tool Lambda roles**: only `AcquireKitDiscoveryRole`, `AcquireKitTrackerRole` and `AcquireKitLandingZoneRole` assume `AcquireKitReadOnlyRole`

## Deployment
- **AWS CDK** (Python) for parent account infrastructure (`deploy/cdk/`)
- **CloudFormation** for the customer-facing read-only role template (single-file, parameterized with ParentAccountId + ExternalId)
- Customer onboarding target: under 30 minutes, zero software installation in their account

## Testing
- **pytest >= 7.0** as the test runner
- **moto >= 5.0** for AWS API mocking in unit tests
- Property-based testing where applicable (Pydantic validators, CIDR overlap logic, severity ranking)
- Integration tests run against a dedicated sandbox AWS account with known-conflicting fixtures
- Fixtures live in `tests/fixtures/` and represent realistic acquired environments (PropTech-shaped data)

## Output Formats
- **Two formats per module deliverable**:
  - JSON conforming to a Pydantic schema in `acquirekit/outputs/schemas/`
  - Human-readable Markdown rendered via Jinja2 templates in `acquirekit/outputs/templates/`
- Severity is always one of: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`

## Local Development
- Virtualenv: `python -m venv .venv && source .venv/bin/activate`
- Install: `pip install -r requirements.txt`
- Modules can be invoked standalone via `python -m acquirekit.agent.tools.<module>` for local testing without AgentCore (or `acquirekit agent local` for the agent flow)
- Makefile wraps common workflows (test, lint, deploy)

## Required Environment Variables
```
ACQUIREKIT_REGION=us-east-1
ACQUIREKIT_PARENT_ACCOUNT_ID=<parent account id>
ACQUIREKIT_AGENT_RUNTIME_ARN=arn:aws:bedrock-agentcore:<region>:<id>:runtime/<name>
ACQUIREKIT_BASELINE_PATH=./acquirekit/baselines/
ACQUIREKIT_OUTPUT_PATH=./outputs/
```

## Coding Conventions
- Type hints required on every function signature
- Pydantic models for all data crossing module boundaries — no untyped dicts
- Error handling: catch per-resource failures, log them, continue scanning. A single resource error must never abort the full scan.
- Logging via `logging` stdlib (no print). Structured fields where possible.
- No secrets in code or fixtures. ExternalId values come from Secrets Manager (by account alias) or the environment; never from a tool argument.
- Inclusive language per inclusive-language standards (allowlist/denylist, primary/replica, etc.)
