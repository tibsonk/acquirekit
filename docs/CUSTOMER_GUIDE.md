# Customer Onboarding Guide

## Overview

AcquireKit automates the assessment and integration planning of your acquired AWS environment into a parent company's infrastructure. It performs a read-only scan of your account and produces a complete set of deliverables: environment inventory, security posture assessment, conflict detection report, AI-generated merge plan, and ongoing integration tracking.

Onboarding completes in under 30 minutes. Zero software is installed in your account.

## Onboarding Steps

### Step 1: Receive Your ExternalId

Your integration engineer provides you with a unique ExternalId. This value gates access to the read-only role and ensures only authorized scans can assume the role in your account.

### Step 2: Deploy the CloudFormation Template

Deploy the CloudFormation template (`acquirekit/iam/acquired_role.yaml`) in your acquired AWS account with these parameters:

| Parameter | Description |
|-----------|-------------|
| `ParentAccountId` | The AcquireKit parent account ID (provided by your integration contact) |
| `TrustedRoleArns` | Comma-separated role ARNs in the parent account that may assume the role (your integration contact gives them: the operator role, and for the deployed agent `AcquireKitDiscoveryRole`, `AcquireKitTrackerRole` and `AcquireKitLandingZoneRole`). These roles must already exist in the parent account |
| `ExternalId` | The unique ID from Step 1 |

Deployment takes approximately 2 minutes and creates a single IAM role.

**One-click link.** Your integration engineer can send you a link that opens the CloudFormation
console with the template and parameters filled in. They build it with:

```bash
acquirekit role-link --template-url https://<BUCKET>.s3.amazonaws.com/acquired_role.yaml \
  --parent-account <PARENT_ACCOUNT_ID>
```

The template must be hosted by the person who sends the link, in their own S3 bucket that the
customer's account can read (for example a presigned URL, or a bucket policy that allows
the customer account). AcquireKit does not host it. Check the template contents in the console
before you create the stack. You still type the ExternalId yourself; it is not put in the link.

**Many accounts.** If the acquired company has an AWS Organization, deploy
`acquirekit/iam/stackset_role.yaml` as a service-managed StackSet instead. It has the same permissions
and the same Deny statements.

**About the ExternalId.** The ExternalId is a CloudFormation parameter and ends up in the role's
trust policy. Anyone who can call `iam:GetRole` in your account can read it. `NoEcho` only hides it
in the CloudFormation console and API output. It is a guard against the confused-deputy problem, not
a password. Use a fresh random value for each engagement (`acquirekit gen-external-id`), and
delete the stack when the assessment ends.

### Step 3: Send the Role ARN Back

Once the stack completes, send the resulting role ARN back to your integration contact. This is the only piece of information needed to begin the assessment.

## What Gets Created in Your Account

- **One IAM role:** `AcquireKitReadOnlyRole`
- **Attached managed policies:** `SecurityAudit`, `ViewOnlyAccess`
- **An inline policy** with explicit `Deny` on all mutating actions (create, update, delete, put, run, terminate, etc.)
- **A trust policy** that only allows assumption from the AcquireKit parent account, gated by your ExternalId

## What You Receive

### Module 1: Environment Inventory

A complete catalog of all AWS resources in your acquired account, including:

- **Compute:** EC2 instances, Lambda functions, ECS clusters
- **Networking:** VPCs, subnets, security groups, route tables, NAT gateways
- **Storage:** S3 buckets, EBS volumes
- **Databases:** RDS instances, DynamoDB tables
- **Identity:** IAM roles, users, policies, groups
- **Other:** CloudFormation stacks, CloudWatch alarms, SNS topics

Delivered as:
- **JSON** (machine-readable, suitable for automation and further analysis)
- **Markdown** (human-readable, suitable for executive review and documentation)

### Module 2: Security Posture Scorecard

An 8-dimension security assessment that evaluates your environment against enterprise best practices:

| Dimension | What It Checks |
|-----------|---------------|
| IAM | Overprivileged roles, unused credentials, missing MFA |
| Encryption | Unencrypted storage, missing KMS rotation, TLS gaps |
| Network | Open security groups, public subnets, missing NACLs |
| Logging | CloudTrail gaps, missing flow logs, disabled Config |
| Tagging | Inconsistent naming, missing cost-allocation tags |
| Data Protection | Public S3 buckets, unencrypted snapshots, backup gaps |
| Incident Response | Missing GuardDuty, no alerting rules, absent runbooks |
| Compliance | Regulatory framework alignment, audit readiness |

Each finding includes:
- **Severity:** CRITICAL, HIGH, MEDIUM, LOW, or INFO
- **Current state:** What was found
- **Required state:** What the target should be
- **Remediation steps:** Specific actions to resolve the finding

### Module 3: Conflict Report

Detects integration conflicts that would cause issues during account merger:

- **CIDR overlap detection** at VPC and subnet level between acquired and parent environments
- **IAM naming collisions** where roles, policies, or users share names across accounts
- **Trust policy contradictions** where existing trust relationships conflict with the target architecture
- **Security group overlap analysis** identifying rules that would conflict post-merge
- **Resource quota risk assessment** flagging services approaching limits when environments combine

### Module 4: Merge Plan

An AI-generated phased integration roadmap:

- **Phased approach:** Work broken into 1-2 week integration phases
- **Priority ordering:** Phases prioritized by security criticality (CRITICAL and HIGH findings first)
- **Quick wins identified:** Tasks estimated under 8 hours of effort, suitable for immediate action
- **Dependency graph:** Visual representation of task dependencies and sequencing
- **Effort estimates:** Each task includes rough level-of-effort and required expertise

### Module 5: Integration Tracker

A real-time remediation progress dashboard:

- **Task tracking:** Maps merge plan tasks to actionable work items
- **Compliance monitoring:** Maps tasks to AWS Config compliance rules for automated progress detection
- **Blocker detection:** Identifies tasks that cannot proceed due to unresolved dependencies
- **Dependency enforcement:** Ensures prerequisite tasks complete before dependent work begins
- **Status reporting:** At-a-glance view of overall integration progress

### Management-account mapping and migration runbook

For each acquired account, the mapping shows what the parent organization will do to it, and the runbook is the ordered list of steps to get it there:

- **Target OU** and why, the **SCPs** on that path and the resources each would deny or break, and the **Control Tower controls** that will flag the account
- **Shared jobs:** which parent account takes over log archive, security tooling, network and IAM Identity Center
- **Address ranges** against the parent's, with a proposed free range wherever they overlap
- **Roles** mapped to Identity Center permission sets and groups
- **Runbook:** phases from pre-flight checks to rollback. Each step names who runs it and in which account, gives the exact AWS CLI command (or console path) with your real values, a check that proves it worked, a rollback and its dependencies. Steps that are hard to undo are marked

AcquireKit only writes these. It never runs a step: your administrators do, after reading each command. `runbook.sh` only prints the commands. Details: [Mapping and runbook](architecture/runbook.md).

## Sample Outputs

Full sample files demonstrating each module's output are available in the `docs/examples/` directory (start with the [inventory sample](examples/inventory-sample.md)):

- `inventory-sample.json` / `inventory-sample.md` — Environment Inventory
- `scorecard-sample.json` / `scorecard-sample.md` — Security Posture Scorecard
- `conflicts-sample.json` / `conflicts-sample.md` — Conflict Report
- `merge-plan-sample.md` — Merge Plan

## What AcquireKit Does NOT Do

- **Does not modify your account** — every mutating API call is explicitly denied via IAM policy
- **Does not install software** — no agents, daemons, or packages are deployed in your environment
- **Does not copy raw data out** — only assessment outputs (metadata and findings) leave the account boundary
- **Does not require persistent credentials** — STS sessions are time-limited to 1 hour
- **Does not replace professional services advisory** — AcquireKit accelerates assessment; complex migrations still benefit from professional services engagement
- **Does not handle non-AWS clouds** — Azure, GCP, and on-premises environments are out of scope

## FAQ

**What data leaves my account?**

Only assessment outputs: resource metadata (instance types, VPC CIDRs, policy documents), security findings, and conflict analysis. No raw data, credentials, or customer PII is transmitted. All outputs are structured JSON conforming to documented schemas.

**Can AcquireKit modify my resources?**

No. Every mutating API call is explicitly denied via an inline IAM policy attached to the read-only role. Actions like `ec2:RunInstances`, `s3:PutObject`, `iam:CreateRole`, `rds:DeleteDBInstance`, and all other create/update/delete/put operations are blocked. AcquireKit is strictly read-only.

**How long does a scan take?**

Typically 5-15 minutes for the initial discovery scan, depending on account size and number of resources. The full assessment (all modules including AI-generated merge plan) completes within 1 hour.

**What permissions are granted?**

`SecurityAudit` and `ViewOnlyAccess` AWS managed policies. These provide read-only access to resource configurations and security metadata. An inline Deny policy explicitly blocks all create, update, delete, and put actions as an additional safeguard.

**What if I have multiple acquired accounts?**

Run AcquireKit separately for each account. Each gets its own ExternalId and dedicated read-only role. Results are produced independently per account.

## What Happens Next

Timeline from role deployment to receiving deliverables:

| Day | Activity |
|-----|----------|
| Day 0 | Deploy read-only role (30 minutes) |
| Day 0-1 | Discovery scan runs, Environment Inventory produced |
| Day 1-2 | Security assessment and conflict detection complete |
| Day 2-3 | Merge plan generated by AI, reviewed by your integration contact |
| Day 3+ | operator presents findings and merge plan to your team |
| Ongoing | Integration Tracker monitors remediation progress |

Your operator will schedule a findings review session once the merge plan is ready. This session covers the security posture assessment, identified conflicts, and the recommended integration roadmap with prioritized actions.
