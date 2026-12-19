# AcquireKit Merge Plan — Account 123456789012 → 987654321098

_Generated at (UTC): 2024-11-15T14:32:07Z_

_Schema version: `1.0`_

## Executive Summary

| Metric | Value |
|---|---|
| Total phases | 4 |
| Total duration | 6.0 weeks |
| Total tasks | 15 |
| Quick wins | 4 |

## Dependency Graph

```mermaid
flowchart TD
    subgraph "Phase 1: Critical Security (Week 1-2)"
        T1[Restrict wildcard IAM]
        T2[Close SSH 0.0.0.0/0]
        T3[Enable MFA]
        T4[Encrypt EBS volumes]
    end
    subgraph "Phase 2: Network Integration (Week 3-4)"
        T5[Re-address CIDR overlap]
        T6[Configure VPC peering]
        T7[Resolve SG conflicts]
    end
    subgraph "Phase 3: Identity & Naming (Week 4-5)"
        T8[Rename conflicting IAM roles]
        T9[Rename S3 buckets]
        T10[Update Lambda functions]
    end
    subgraph "Phase 4: Optimization (Week 5-6)"
        T11[Consolidate logging]
        T12[Implement tagging]
        T13[Request quota increases]
        T14[Enable GuardDuty]
        T15[Review external trusts]
    end
    T1 --> T5
    T2 --> T6
    T5 --> T8
    T6 --> T8
    T7 --> T10
```

## Phase Details

### Phase 1: Critical Security (Week 1-2)

**Duration:** 2.0 weeks

**Objectives:**
- Eliminate all CRITICAL and HIGH severity security findings before network integration begins
- Establish baseline security posture aligned with parent organization standards
- Ensure no open attack vectors exist during the integration window

#### Tasks

| Task ID | Description | Owner | Priority | Effort (h) | Dependencies |
|---|---|---|---|---|---|
| `T1` | Restrict wildcard IAM policies — replace `*:*` with least-privilege scoped permissions across 3 roles | Acquired Team | `CRITICAL` | 6.0 | — |
| `T2` | Close SSH ingress from 0.0.0.0/0 on sg-0a1b2c3d4e5f (production web tier) | Acquired Team | `CRITICAL` | 2.0 | — |
| `T3` | Enable MFA on all IAM console users (7 users identified without MFA) | Both Teams | `HIGH` | 4.0 | — |
| `T4` | Encrypt unencrypted EBS volumes (vol-0abc123, vol-0def456) using parent KMS key | Acquired Team | `HIGH` | 8.0 | — |

#### Risk Factors
- Wildcard IAM restriction may break undocumented service dependencies
- EBS encryption requires volume snapshots and recreation, causing brief downtime windows
- MFA rollout requires coordination with acquired team members who may lack hardware tokens

#### Success Criteria
- Zero CRITICAL findings in re-scan of IAM policies
- No security groups with 0.0.0.0/0 ingress on SSH/RDP ports
- 100% MFA enforcement verified via IAM credential report
- All EBS volumes encrypted with customer-managed KMS key

### Phase 2: Network Integration (Week 3-4)

**Duration:** 1.5 weeks

**Objectives:**
- Resolve CIDR overlap between acquired VPC (10.0.0.0/16) and parent VPC (10.0.0.0/16)
- Establish VPC peering for shared services connectivity
- Unify security group rules to eliminate conflicting access patterns

#### Tasks

| Task ID | Description | Owner | Priority | Effort (h) | Dependencies |
|---|---|---|---|---|---|
| `T5` | Re-address acquired VPC from 10.0.0.0/16 to 10.100.0.0/16 — migrate 4 subnets and update route tables | Both Teams | `CRITICAL` | 16.0 | T1 |
| `T6` | Configure VPC peering between re-addressed acquired VPC and parent production VPC with route propagation | Parent Team | `HIGH` | 8.0 | T2 |
| `T7` | Resolve security group conflicts — merge overlapping rules for shared application ports (443, 8080, 5432) | Both Teams | `MEDIUM` | 12.0 | — |

#### Risk Factors
- CIDR re-addressing requires application configuration changes for hardcoded IPs
- VPC peering has a limit of 125 active connections per VPC — verify headroom
- DNS resolution across peered VPCs requires Route 53 resolver rules

#### Success Criteria
- No CIDR overlaps detected in re-scan
- VPC peering connection in active state with traffic flowing bidirectionally
- Application health checks passing through peered connection
- Security group rule count reduced by at least 30%

### Phase 3: Identity & Naming (Week 4-5)

**Duration:** 1.5 weeks

**Objectives:**
- Eliminate IAM role naming collisions that block consolidated account management
- Resolve S3 bucket naming conflicts for unified data access
- Update Lambda function references to use new resource names

#### Tasks

| Task ID | Description | Owner | Priority | Effort (h) | Dependencies |
|---|---|---|---|---|---|
| `T8` | Rename conflicting IAM roles: `DataProcessor` → `acme-DataProcessor`, `AdminRole` → `acme-AdminRole` | Acquired Team | `HIGH` | 6.0 | T5, T6 |
| `T9` | Rename S3 buckets with prefix: `data-lake` → `acme-proptech-data-lake`, `backups` → `acme-proptech-backups` | Acquired Team | `MEDIUM` | 8.0 | — |
| `T10` | Update 3 Lambda functions (ingest-handler, transform-pipeline, export-job) with new IAM role ARNs and S3 paths | Acquired Team | `MEDIUM` | 10.0 | T7 |

#### Risk Factors
- IAM role renaming requires updating all trust policies and inline policies referencing old names
- S3 bucket renaming requires creating new buckets and migrating objects (no in-place rename)
- Lambda function updates need coordinated deployment to avoid partial failure states

#### Success Criteria
- Zero naming collisions detected in consolidated IAM role listing
- All S3 buckets accessible via new names with old buckets deleted or redirected
- Lambda functions executing successfully with new resource references (verified via CloudWatch)

### Phase 4: Optimization (Week 5-6)

**Duration:** 1.0 weeks

**Objectives:**
- Consolidate operational tooling under parent organization standards
- Implement unified tagging strategy for cost allocation and governance
- Strengthen detective controls for ongoing security monitoring

#### Tasks

| Task ID | Description | Owner | Priority | Effort (h) | Dependencies |
|---|---|---|---|---|---|
| `T11` | Consolidate CloudWatch log groups into parent organization's centralized logging account | Parent Team | `MEDIUM` | 6.0 | — |
| `T12` | Implement parent tagging strategy (Environment, CostCenter, Team, Application) across all 47 untagged resources | Both Teams | `LOW` | 8.0 | — |
| `T13` | Request service quota increases for combined workload: EC2 instances (current 20 → 50), EBS volumes (current 100 → 200) | Parent Team | `LOW` | 2.0 | — |
| `T14` | Enable GuardDuty in acquired account and link to parent organization detector | Parent Team | `MEDIUM` | 3.0 | — |
| `T15` | Review and remediate 2 external IAM trust relationships pointing to third-party accounts | Both Teams | `HIGH` | 4.0 | — |

#### Risk Factors
- Log group consolidation may require updating application logging configurations
- Tagging at scale may hit API rate limits — implement exponential backoff
- Quota increase requests have variable approval timelines (24-72 hours)

#### Success Criteria
- All CloudWatch logs flowing to centralized account within 24 hours
- 100% tag compliance on acquired account resources per parent policy
- Service quotas increased to support combined workload without throttling
- GuardDuty findings visible in parent organization Security Hub dashboard

## Quick Wins

Tasks flagged as quick wins (effort ≤ 8h addressing HIGH/CRITICAL findings):

| Task ID | Description | Owner | Effort (h) |
|---|---|---|---|
| `T1` | Restrict wildcard IAM policies — replace `*:*` with least-privilege scoped permissions across 3 roles | Acquired Team | 6.0 |
| `T2` | Close SSH ingress from 0.0.0.0/0 on sg-0a1b2c3d4e5f (production web tier) | Acquired Team | 2.0 |
| `T3` | Enable MFA on all IAM console users (7 users identified without MFA) | Both Teams | 4.0 |
| `T15` | Review and remediate 2 external IAM trust relationships pointing to third-party accounts | Both Teams | 4.0 |

## Metadata

| Field | Value |
|---|---|
| Source inventory account | `123456789012` |
| Source conflict count | 9 |
| Scorecard available | Yes |
| Model ID | `anthropic.claude-sonnet-4-20250514` |
