# AcquireKit — Full Technical Specification

**Purpose:** This document provides everything needed to set up, configure, and build the AcquireKit project in Kiro. Hand this to Kiro as the project context.

---

## 1. Project Overview

**What AcquireKit does:** Automates the assessment and integration planning of acquired company AWS environments into a parent company's existing AWS infrastructure.

**The problem it solves:** When Company A acquires Company B, Company B's AWS accounts (resources, IAM roles, networking, security policies, workloads) must be merged into Company A's infrastructure. Today this takes 4-12 weeks of manual work per acquisition. AcquireKit compresses this to under 1 week.

**Built on:** Amazon Bedrock AgentCore (Managed Harness) with Claude for merge plan generation.

**Access model:** Strictly read-only. A cross-account IAM role with no write permissions. All data stays in the customer's account.

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     AcquireKit Agent (Bedrock AgentCore)          │
│                                                                   │
│  ┌──────────┐  ┌──────────────┐  ┌──────────────┐               │
│  │ Module 1 │  │   Module 2   │  │   Module 3   │               │
│  │Discovery │──│  Security    │──│  Conflict    │               │
│  │          │  │  Assessment  │  │  Detection   │               │
│  └────┬─────┘  └──────┬───────┘  └──────┬───────┘               │
│       │                │                  │                       │
│       └────────────────┼──────────────────┘                       │
│                        ▼                                          │
│              ┌──────────────────┐    ┌──────────────────┐        │
│              │    Module 4      │    │    Module 5      │        │
│              │  Merge Plan Gen  │    │  Integration     │        │
│              │  (Claude/Bedrock)│    │  Tracker         │        │
│              └──────────────────┘    └──────────────────┘        │
└─────────────────────────────────────────────────────────────────┘
         │                                        │
         ▼                                        ▼
┌─────────────────┐                    ┌─────────────────┐
│ Acquired Account│                    │ Parent Account  │
│ (read-only role)│                    │ (baseline/SCPs) │
└─────────────────┘                    └─────────────────┘
```

### Data Flow:
1. Module 1 scans the acquired account → produces Environment Inventory
2. Module 2 compares inventory against parent's security baseline → produces Posture Scorecard
3. Module 3 compares infrastructure against parent's infrastructure → produces Conflict Report
4. Module 4 takes outputs from 1-3, uses Claude to generate a prioritized Merge Plan
5. Module 5 monitors remediation progress via Config/CloudTrail → produces Status Dashboard

---

## 3. Project Structure

```
acquirekit/
├── .kiro/
│   ├── steering.md              # Kiro project context and conventions
│   ├── specs/
│   │   ├── discovery.md         # Module 1 spec
│   │   ├── security.md          # Module 2 spec
│   │   ├── conflicts.md         # Module 3 spec
│   │   ├── merge_plan.md        # Module 4 spec
│   │   └── tracker.md           # Module 5 spec
│   └── product.md               # Product requirements
├── src/
│   ├── agent/
│   │   ├── agent_config.json    # AgentCore agent definition
│   │   ├── tools/
│   │   │   ├── discovery.py     # Module 1 tool implementation
│   │   │   ├── security.py      # Module 2 tool implementation
│   │   │   ├── conflicts.py     # Module 3 tool implementation
│   │   │   ├── merge_plan.py    # Module 4 tool implementation
│   │   │   └── tracker.py       # Module 5 tool implementation
│   │   └── prompts/
│   │       ├── system_prompt.txt       # Agent system prompt
│   │       ├── merge_plan_prompt.txt   # Module 4 Claude prompt
│   │       └── assessment_prompt.txt   # Module 2 Claude prompt
│   ├── iam/
│   │   ├── acquired_role.json          # CloudFormation for acquired account role
│   │   ├── parent_role.json            # CloudFormation for parent account role
│   │   └── agent_execution_role.json   # Role for AgentCore agent execution
│   ├── baselines/
│   │   ├── security_baseline.json      # Default security baseline template
│   │   ├── network_baseline.json       # Default network standards
│   │   └── iam_baseline.json           # Default IAM standards
│   └── outputs/
│       ├── schemas/
│       │   ├── inventory_schema.json   # Module 1 output format
│       │   ├── scorecard_schema.json   # Module 2 output format
│       │   ├── conflict_schema.json    # Module 3 output format
│       │   └── merge_plan_schema.json  # Module 4 output format
│       └── templates/
│           ├── inventory_template.md   # Human-readable inventory
│           ├── scorecard_template.md   # Human-readable scorecard
│           ├── conflict_template.md    # Human-readable conflict report
│           └── merge_plan_template.md  # Human-readable merge plan
├── tests/
│   ├── unit/
│   │   ├── test_discovery.py
│   │   ├── test_security.py
│   │   ├── test_conflicts.py
│   │   └── test_merge_plan.py
│   ├── integration/
│   │   └── test_end_to_end.py
│   └── fixtures/
│       ├── sample_account_data.json    # Mock acquired account data
│       ├── sample_parent_baseline.json # Mock parent baseline
│       └── sample_conflicts.json       # Expected conflict output
├── deploy/
│   ├── cdk/
│   │   ├── app.py
│   │   ├── stacks/
│   │   │   ├── agent_stack.py          # AgentCore deployment
│   │   │   └── iam_stack.py            # Cross-account roles
│   │   └── cdk.json
│   └── scripts/
│       ├── deploy_agent.sh
│       ├── setup_cross_account_role.sh
│       └── run_assessment.sh
├── docs/
│   ├── README.md
│   ├── SETUP.md
│   ├── ARCHITECTURE.md
│   └── CUSTOMER_GUIDE.md              # Guide for customer teams
├── requirements.txt
├── pyproject.toml
└── Makefile
```

---

## 4. AWS Services and APIs Required

### Core Services:
| Service | Purpose | API Actions Needed |
|---------|---------|-------------------|
| **Bedrock AgentCore** | Agent hosting and orchestration | CreateAgent, InvokeAgent, CreateAgentActionGroup |
| **Bedrock (Claude)** | Merge plan generation (Module 4) | InvokeModel (anthropic.claude-sonnet-4-20250514) |
| **AWS Organizations** | List accounts, get org structure | ListAccounts, DescribeOrganization, ListRoots |
| **AWS Config** | Resource inventory, compliance state | ListDiscoveredResources, GetResourceConfigHistory, DescribeComplianceByResource |
| **Resource Explorer** | Cross-account resource discovery | Search, ListIndexes |
| **IAM** | Role/policy analysis | ListRoles, ListPolicies, GetPolicy, SimulatePrincipalPolicy |
| **EC2** | VPC, subnet, CIDR discovery | DescribeVpcs, DescribeSubnets, DescribeSecurityGroups, DescribeNetworkInterfaces |
| **S3** | Bucket inventory, policies | ListBuckets, GetBucketPolicy, GetBucketEncryption |
| **RDS** | Database inventory | DescribeDBInstances, DescribeDBClusters |
| **CloudTrail** | Integration progress monitoring | LookupEvents, GetTrailStatus |
| **Security Hub** | Security findings aggregation | GetFindings, BatchGetSecurityControls |
| **GuardDuty** | Threat detection status | ListDetectors, GetFindings |
| **CloudFormation** | Deploy IAM roles | CreateStack, DescribeStacks |
| **STS** | Cross-account assume role | AssumeRole |

### Optional/Enhancement Services:
| Service | Purpose |
|---------|---------|
| **IAM Access Analyzer** | Unused access, external access findings |
| **AWS Trusted Advisor** | Cost and security checks |
| **Cost Explorer** | Spend analysis on acquired accounts |
| **Service Catalog** | Governance patterns |

---

## 5. IAM Roles and Credentials

### Role 1: AcquireKit Read-Only Role (deployed in ACQUIRED account)

```json
{
  "RoleName": "AcquireKitReadOnlyRole",
  "Description": "Read-only cross-account role for AcquireKit environment discovery",
  "AssumeRolePolicyDocument": {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::<PARENT_ACCOUNT_ID>:role/AcquireKitAgentExecutionRole"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "<UNIQUE_EXTERNAL_ID>"
        }
      }
    }]
  },
  "ManagedPolicyArns": [
    "arn:aws:iam::aws:policy/SecurityAudit",
    "arn:aws:iam::aws:policy/ViewOnlyAccess"
  ],
  "InlinePolicies": {
    "AcquireKitAdditionalReadOnly": {
      "Version": "2012-10-17",
      "Statement": [
        {
          "Effect": "Allow",
          "Action": [
            "config:Describe*",
            "config:Get*",
            "config:List*",
            "resource-explorer-2:Search",
            "resource-explorer-2:List*",
            "organizations:Describe*",
            "organizations:List*",
            "access-analyzer:List*",
            "access-analyzer:Get*",
            "securityhub:Get*",
            "securityhub:List*",
            "guardduty:Get*",
            "guardduty:List*",
            "cloudtrail:LookupEvents",
            "cloudtrail:GetTrailStatus",
            "ce:GetCostAndUsage",
            "ce:GetCostForecast"
          ],
          "Resource": "*"
        },
        {
          "Effect": "Deny",
          "Action": [
            "iam:CreateRole",
            "iam:DeleteRole",
            "iam:AttachRolePolicy",
            "iam:DetachRolePolicy",
            "iam:PutRolePolicy",
            "ec2:RunInstances",
            "ec2:TerminateInstances",
            "s3:DeleteObject",
            "s3:PutObject",
            "rds:DeleteDBInstance",
            "rds:CreateDBInstance"
          ],
          "Resource": "*"
        }
      ]
    }
  }
}
```

### Role 2: AcquireKit Agent Execution Role (in PARENT account)

```json
{
  "RoleName": "AcquireKitAgentExecutionRole",
  "Description": "Execution role for AcquireKit Bedrock AgentCore agent",
  "AssumeRolePolicyDocument": {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {
        "Service": "bedrock.amazonaws.com"
      },
      "Action": "sts:AssumeRole"
    }]
  },
  "InlinePolicies": {
    "AcquireKitAgentPolicy": {
      "Version": "2012-10-17",
      "Statement": [
        {
          "Sid": "AssumeAcquiredAccountRole",
          "Effect": "Allow",
          "Action": "sts:AssumeRole",
          "Resource": "arn:aws:iam::*:role/AcquireKitReadOnlyRole"
        },
        {
          "Sid": "InvokeBedrock",
          "Effect": "Allow",
          "Action": [
            "bedrock:InvokeModel",
            "bedrock:InvokeModelWithResponseStream"
          ],
          "Resource": "arn:aws:bedrock:*::foundation-model/anthropic.claude-*"
        },
        {
          "Sid": "ReadParentBaseline",
          "Effect": "Allow",
          "Action": [
            "config:Describe*",
            "config:Get*",
            "organizations:Describe*",
            "organizations:List*",
            "ec2:Describe*",
            "iam:List*",
            "iam:Get*"
          ],
          "Resource": "*"
        }
      ]
    }
  }
}
```

### Role 3: Parent Account Baseline Reader (optional, in PARENT account)

Used when the parent's baseline is defined in their own AWS Config rules, SCPs, and security standards. The agent reads these to compare against the acquired environment.

---

## 6. Agent Configuration (Bedrock AgentCore)

### Agent Definition:

```json
{
  "agentName": "AcquireKit",
  "description": "AI-powered M&A cloud environment integration tool. Discovers, assesses, and plans the integration of acquired company AWS environments.",
  "foundationModel": "anthropic.claude-sonnet-4-20250514",
  "agentResourceRoleArn": "arn:aws:iam::<PARENT_ACCOUNT_ID>:role/AcquireKitAgentExecutionRole",
  "instruction": "You are AcquireKit, an AI agent that helps infrastructure teams integrate acquired company cloud environments into their parent organization's AWS infrastructure. You have access to tools that scan AWS accounts (read-only), assess security posture, detect conflicts, and generate integration plans. Always operate in read-only mode. Never suggest or attempt modifications to any account. Present findings in structured, actionable format with severity ratings and prioritized recommendations.",
  "idleSessionTTLInSeconds": 1800,
  "actionGroups": [
    {
      "actionGroupName": "DiscoveryTools",
      "description": "Scan and inventory acquired AWS accounts",
      "actionGroupExecutor": { "lambda": "arn:aws:lambda:<REGION>:<ACCOUNT>:function:acquirekit-discovery" }
    },
    {
      "actionGroupName": "SecurityAssessment",
      "description": "Evaluate security posture against parent baseline",
      "actionGroupExecutor": { "lambda": "arn:aws:lambda:<REGION>:<ACCOUNT>:function:acquirekit-security" }
    },
    {
      "actionGroupName": "ConflictDetection",
      "description": "Identify infrastructure conflicts between accounts",
      "actionGroupExecutor": { "lambda": "arn:aws:lambda:<REGION>:<ACCOUNT>:function:acquirekit-conflicts" }
    },
    {
      "actionGroupName": "IntegrationTracker",
      "description": "Monitor remediation progress",
      "actionGroupExecutor": { "lambda": "arn:aws:lambda:<REGION>:<ACCOUNT>:function:acquirekit-tracker" }
    }
  ]
}
```

---

## 7. Module Specifications

### Module 1: Discovery

**Input:** Acquired account ID(s) + cross-account role ARN
**Output:** JSON inventory document

**What it discovers:**
- All EC2 instances (ID, type, AZ, state, tags, security groups)
- All VPCs (CIDR, subnets, route tables, NAT gateways, peering connections)
- All S3 buckets (name, region, encryption, public access, policies)
- All RDS instances/clusters (engine, version, multi-AZ, encryption, backup)
- All IAM roles and policies (name, trust policy, attached policies, last used)
- All Lambda functions (runtime, memory, triggers, VPC config)
- All ECS/EKS clusters (type, node count, services)
- Security groups and their rules
- CloudFormation stacks
- Cost data (last 3 months spend by service)
- Tags across all resources
- Cross-account resource references (S3 policies referencing external accounts, IAM trust relationships)

**API calls:**
```python
# Core discovery flow
sts.assume_role(RoleArn=acquired_role_arn, ExternalId=external_id)
ec2.describe_vpcs()
ec2.describe_subnets()
ec2.describe_instances()
ec2.describe_security_groups()
s3.list_buckets()
rds.describe_db_instances()
iam.list_roles()
iam.list_policies(Scope='Local')
lambda_client.list_functions()
ecs.list_clusters()
config.list_discovered_resources()
ce.get_cost_and_usage(TimePeriod={Start, End}, Granularity='MONTHLY', Metrics=['UnblendedCost'])
resource_explorer.search(QueryString='*')
```

### Module 2: Security Posture Assessment

**Input:** Module 1 inventory + parent security baseline (JSON)
**Output:** Security Posture Scorecard (JSON + Markdown)

**What it evaluates:**

| Dimension | Checks | Scoring |
|-----------|--------|---------|
| Encryption | S3 bucket encryption, RDS encryption, EBS encryption, in-transit TLS | 0-100 per dimension |
| Public Exposure | Public S3 buckets, public security group rules (0.0.0.0/0), public IPs on instances | Critical/High/Medium/Low |
| IAM Hygiene | Unused roles (90+ days), overly permissive policies, no MFA on root, access keys age | Pass/Fail per check |
| Logging | CloudTrail enabled, VPC Flow Logs, S3 access logging, Config recorder active | Coverage percentage |
| Compliance | Config conformance packs, Security Hub findings, GuardDuty findings | Finding count by severity |
| Network Isolation | VPC peering, Transit Gateway attachments, public subnets, NAT configuration | Risk score |

**Baseline comparison logic:**
```python
def assess_security(inventory, parent_baseline):
    scorecard = {}
    for dimension in parent_baseline['dimensions']:
        acquired_state = extract_dimension_state(inventory, dimension)
        required_state = dimension['required_state']
        gaps = compare(acquired_state, required_state)
        scorecard[dimension['name']] = {
            'score': calculate_score(gaps),
            'gaps': gaps,
            'severity': max_severity(gaps),
            'remediation_effort': estimate_effort(gaps)
        }
    return scorecard
```

### Module 3: Conflict Detection

**Input:** Module 1 inventory + parent account infrastructure data
**Output:** Conflict Report (JSON + Markdown)

**Conflict types detected:**

| Conflict Type | How Detected | Severity |
|---------------|-------------|----------|
| CIDR overlap | Compare all VPC/subnet CIDR ranges between accounts | Critical (blocks peering/TGW) |
| Naming collision | Compare resource names, tags, S3 bucket names | Medium (causes confusion) |
| IAM policy contradiction | Compare SCP boundaries, permission boundaries | High (security risk) |
| Duplicate resources | Same service, same config, same purpose in both accounts | Low (cost waste) |
| Security group conflict | Overlapping group names with different rules | Medium |
| DNS conflicts | Same hosted zone names, overlapping records | High |
| Account-level settings | Different regions enabled, different support plans, different org policies | Low-Medium |

**Detection logic:**
```python
def detect_conflicts(acquired_inventory, parent_inventory):
    conflicts = []
    
    # CIDR overlap detection
    acquired_cidrs = extract_all_cidrs(acquired_inventory)
    parent_cidrs = extract_all_cidrs(parent_inventory)
    for a_cidr in acquired_cidrs:
        for p_cidr in parent_cidrs:
            if networks_overlap(a_cidr, p_cidr):
                conflicts.append({
                    'type': 'CIDR_OVERLAP',
                    'severity': 'CRITICAL',
                    'acquired': a_cidr,
                    'parent': p_cidr,
                    'resolution': suggest_cidr_resolution(a_cidr, p_cidr)
                })
    
    # Naming collisions
    # IAM contradictions
    # ... etc
    
    return sorted(conflicts, key=lambda c: SEVERITY_ORDER[c['severity']])
```

### Module 4: Merge Plan Generation

**Input:** Outputs from Modules 1, 2, and 3
**Output:** Phased integration roadmap (Markdown)

**This module uses Claude (Bedrock) to synthesize findings into a plan:**

```python
def generate_merge_plan(inventory, scorecard, conflicts, customer_constraints=None):
    prompt = f"""You are an AWS infrastructure architect planning the integration of an acquired company's cloud environment into the parent company's infrastructure.

Based on the following assessment data, produce a phased integration roadmap.

## Environment Inventory Summary
{summarize_inventory(inventory)}

## Security Posture Scorecard
{format_scorecard(scorecard)}

## Detected Conflicts
{format_conflicts(conflicts)}

## Customer Constraints
{customer_constraints or 'No specific constraints provided.'}

## Requirements
- Prioritize by: (1) security-critical gaps, (2) blocking conflicts, (3) compliance requirements, (4) operational efficiency
- Each phase should be completable in 1-2 weeks
- Assign clear owners (acquired team vs. parent team vs. both)
- Include estimated effort (hours) per task
- Flag dependencies between tasks
- Identify quick wins (< 1 day effort, high impact)

Produce the plan in the following format:
### Phase 1: [Name] (Week X-Y)
- Task 1: [description] | Owner: [team] | Effort: [hours] | Dependency: [none/task]
- ...

### Phase 2: ...
"""
    
    response = bedrock.invoke_model(
        modelId='anthropic.claude-sonnet-4-20250514',
        body=json.dumps({
            'anthropic_version': 'bedrock-2023-05-31',
            'max_tokens': 8000,
            'messages': [{'role': 'user', 'content': prompt}]
        })
    )
    return parse_plan(response)
```

### Module 5: Integration Tracker

**Input:** Merge Plan + ongoing Config/CloudTrail signals
**Output:** Status dashboard (JSON + Markdown summary)

**What it monitors:**
- Config rule compliance changes (gaps being closed)
- CloudTrail events indicating remediation (role deletions, policy changes, CIDR modifications)
- Security Hub finding resolution
- Resource creation/deletion events matching the plan

---

## 8. Setup Requirements

### Prerequisites:
1. **AWS Account** (parent/operator account where AcquireKit runs)
2. **Bedrock access** enabled in the region (Claude Sonnet model access)
3. **AgentCore** access (may require preview/GA access)
4. **Python 3.11+**
5. **AWS CDK** (for deployment)
6. **AWS CLI** configured with appropriate credentials

### Environment Variables:
```bash
ACQUIREKIT_REGION=us-east-1
ACQUIREKIT_PARENT_ACCOUNT_ID=<PARENT_ACCOUNT_ID>
ACQUIREKIT_AGENT_ROLE_ARN=arn:aws:iam::<PARENT_ACCOUNT_ID>:role/AcquireKitAgentExecutionRole
ACQUIREKIT_MODEL_ID=anthropic.claude-sonnet-4-20250514
ACQUIREKIT_BASELINE_PATH=./src/baselines/
ACQUIREKIT_OUTPUT_PATH=./outputs/
```

### Python Dependencies:
```
boto3>=1.34.0
botocore>=1.34.0
pydantic>=2.0
rich>=13.0
jinja2>=3.1
ipaddress  # stdlib, for CIDR calculations
networkx>=3.0  # for dependency graphing
pytest>=7.0
moto>=5.0  # for AWS mocking in tests
```

---

## 9. Kiro Steering File

Save this as `.kiro/steering.md`:

```markdown
# AcquireKit Project

## What This Is
AcquireKit is an AI-powered tool that automates M&A cloud environment integration.
It scans acquired AWS accounts (read-only), assesses security posture, detects
infrastructure conflicts, and generates prioritized integration plans using Claude.

## Architecture
- 5 modules: Discovery, Security Assessment, Conflict Detection, Merge Plan, Tracker
- Built on Amazon Bedrock AgentCore
- All access is READ-ONLY. Never write to customer accounts.
- Claude (Sonnet) used for Module 4 (plan generation) and Module 2 (assessment reasoning)

## Conventions
- Python 3.11+, type hints required on all functions
- Pydantic models for all input/output schemas
- Each module is independently testable
- Output formats: JSON (machine) + Markdown (human-readable)
- All AWS API calls go through a common session manager that handles STS AssumeRole
- Error handling: never crash on a single resource failure — log and continue scanning
- Tests use moto for AWS mocking

## Key Principles
1. READ-ONLY: Never modify anything in any account. Explicit Deny policies in IAM.
2. MODULAR: Each module works independently. Modules 1+3 are the MVP (Phase 1).
3. DEFENSIVE: Handle missing permissions gracefully. If an API call fails, log it and continue.
4. CUSTOMER-SAFE: All data stays in the customer's account. Agent outputs are the only artifacts.
5. ACTIONABLE: Every finding must include a severity rating AND a recommended resolution.

## Phase 1 Focus (MVP)
Build Module 1 (Discovery) and Module 3 (Conflict Detection) first.
Module 2 and 4 come in Phase 2.
Module 5 comes in Phase 3.

## File Organization
- src/agent/tools/ — one file per module
- src/agent/prompts/ — prompt templates for Claude
- src/iam/ — CloudFormation templates for IAM roles
- src/baselines/ — default security/network baselines
- src/outputs/schemas/ — Pydantic output models
- tests/ — unit and integration tests with moto fixtures
```

---

## 10. Kiro Product Requirements (`.kiro/product.md`)

```markdown
# AcquireKit Product Requirements

## User
integration engineers and customer infrastructure teams managing M&A integrations.

## Problem
Integrating acquired company AWS environments takes 4-12 weeks manually.
No automated tool exists that discovers, assesses, and plans this integration.

## Solution
An AI agent that:
1. Scans acquired accounts (read-only) and produces a complete inventory
2. Assesses security posture against the parent's baseline
3. Detects infrastructure conflicts (CIDR overlaps, naming, IAM contradictions)
4. Generates a prioritized, phased merge plan using Claude
5. Tracks remediation progress

## Success Criteria
- Produces accurate inventory for a real multi-account AWS environment
- Detects known conflicts correctly (tested against fixtures)
- Generates actionable merge plans that customer architects validate as useful
- Reduces assessment time from weeks to hours

## Non-Goals (Phase 1)
- Does NOT execute any changes
- Does NOT handle non-AWS cloud environments (Azure, GCP)
- Does NOT replace professional services advisory (complements it)
- Does NOT require customer to install anything beyond a CloudFormation IAM role
```

---

## 11. Development Workflow

### Phase 1 Build Order:
1. **Week 1:** Set up project structure, IAM role CloudFormation, and a working STS AssumeRole flow. Build Module 1 Discovery (core API calls + output schema). Test against a sandbox account.
2. **Week 2:** Complete Module 1 (all resource types). Build Module 3 Conflict Detection (CIDR overlap + naming collisions). Write unit tests with moto.
3. **Week 3:** Deploy to AgentCore. Connect Module 1 + 3 as action groups. Test end-to-end agent invocation. Deploy IAM role to Example Parent Co's acquired account (or test environment).
4. **Week 4:** Pilot with Example Parent Co. Validate output accuracy. Iterate on output formatting.

### How to Run Locally (without AgentCore):
```bash
# Set up virtual environment
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Run discovery against a target account
python -m src.agent.tools.discovery \
  --target-account <ACQUIRED_ACCOUNT_ID> \
  --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_ID>:role/AcquireKitReadOnlyRole \
  --external-id <YOUR_EXTERNAL_ID> \
  --output ./outputs/inventory.json

# Run conflict detection
python -m src.agent.tools.conflicts \
  --acquired-inventory ./outputs/inventory.json \
  --parent-account <PARENT_ACCOUNT_ID> \
  --output ./outputs/conflicts.json

# Run tests
pytest tests/ -v
```

---

## 12. Security Considerations

- **No write access ever.** The IAM role has explicit Deny on all mutating actions.
- **External ID required.** Prevents confused deputy attacks on the cross-account role.
- **Data residency.** All scanning happens via API calls. No data is copied out of the account. Only the assessment outputs (inventory JSON, scorecard, conflict report, plan) leave the account boundary.
- **Least privilege.** The role uses SecurityAudit + ViewOnlyAccess managed policies. Additional inline permissions are scoped to read-only Config, Resource Explorer, and cost data.
- **Audit trail.** All AssumeRole calls and API invocations are logged in CloudTrail in both accounts.
- **Time-limited sessions.** STS sessions are limited to 1 hour. The agent re-assumes as needed.

---

## 13. Output Schemas (Pydantic Models)

```python
from pydantic import BaseModel
from typing import Optional
from enum import Enum

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class ResourceEntry(BaseModel):
    resource_type: str          # e.g., "AWS::EC2::Instance"
    resource_id: str            # e.g., "i-0abc123def456"
    region: str
    tags: dict[str, str] = {}
    properties: dict = {}       # service-specific properties

class EnvironmentInventory(BaseModel):
    account_id: str
    scan_timestamp: str
    total_resources: int
    resources_by_type: dict[str, int]
    resources: list[ResourceEntry]
    vpcs: list[dict]
    iam_roles: list[dict]
    cost_summary: dict          # last 3 months by service
    cross_account_references: list[dict]

class SecurityGap(BaseModel):
    dimension: str
    finding: str
    severity: Severity
    current_state: str
    required_state: str
    remediation: str
    estimated_effort_hours: float

class SecurityScorecard(BaseModel):
    overall_score: int          # 0-100
    dimension_scores: dict[str, int]
    gaps: list[SecurityGap]
    critical_count: int
    high_count: int

class Conflict(BaseModel):
    conflict_type: str          # CIDR_OVERLAP, NAMING_COLLISION, etc.
    severity: Severity
    acquired_resource: str
    parent_resource: str
    description: str
    resolution: str
    estimated_effort_hours: float

class ConflictReport(BaseModel):
    total_conflicts: int
    conflicts_by_severity: dict[str, int]
    conflicts: list[Conflict]
    blocking_conflicts: list[Conflict]  # conflicts that prevent integration

class MergePlanTask(BaseModel):
    phase: int
    task_name: str
    description: str
    owner: str                  # "acquired_team" | "parent_team" | "both" | "professional_services"
    effort_hours: float
    dependencies: list[str] = []
    priority: str              # "quick_win" | "standard" | "complex"

class MergePlan(BaseModel):
    total_phases: int
    estimated_total_weeks: int
    tasks: list[MergePlanTask]
    quick_wins: list[MergePlanTask]
    blocking_items: list[str]
```

---

## 14. Testing Strategy

### Unit Tests (moto):
- Mock all AWS API responses
- Test each module independently
- Validate output schema compliance
- Test edge cases (empty accounts, denied permissions, huge resource counts)

### Integration Tests:
- Use a dedicated test AWS account with known resources
- Deploy the read-only role
- Run full discovery and validate against known state
- Run conflict detection against a known-conflicting account pair

### Fixture Data:
- `sample_account_data.json` — represents a typical acquired PropTech company (2 VPCs, 15 EC2, 3 RDS, 20 IAM roles, 10 S3 buckets)
- `sample_parent_baseline.json` — represents Example Parent Co's security standards
- `expected_inventory.json` — expected Module 1 output for the sample data
- `expected_conflicts.json` — expected Module 3 output for known conflicts (intentional CIDR overlap in fixtures)

---

## 15. Customer Deployment Guide (for Pilot)

### What the customer does (< 30 minutes):
1. Deploy a CloudFormation stack in their acquired account that creates the read-only IAM role
2. Provide the account ID and confirm the role ARN
3. That's it. No agents, no software, no infrastructure changes in their account.

### CloudFormation template (customer deploys this):
```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: AcquireKit Read-Only Assessment Role

Parameters:
  ParentAccountId:
    Type: String
    Description: AWS Account ID of the parent organization
  ExternalId:
    Type: String
    Description: External ID for cross-account access (provided by your integration contact)

Resources:
  AcquireKitRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: AcquireKitReadOnlyRole
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Sub 'arn:aws:iam::${ParentAccountId}:role/AcquireKitAgentExecutionRole'
            Action: 'sts:AssumeRole'
            Condition:
              StringEquals:
                'sts:ExternalId': !Ref ExternalId
      ManagedPolicyArns:
        - 'arn:aws:iam::aws:policy/SecurityAudit'
        - 'arn:aws:iam::aws:policy/ViewOnlyAccess'

Outputs:
  RoleArn:
    Value: !GetAtt AcquireKitRole.Arn
    Description: Provide this ARN to your integration engineer
```

---

## Summary

This specification provides everything Kiro needs to:
1. Scaffold the project structure
2. Understand the architecture and data flow
3. Implement each module with the correct API calls
4. Set up proper IAM roles and security
5. Deploy on Bedrock AgentCore
6. Test against mock and real accounts
7. Package for customer deployment

**Start with:** Module 1 (Discovery) + Module 3 (Conflict Detection) = Phase 1 MVP.
