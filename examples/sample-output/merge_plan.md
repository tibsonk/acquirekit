# AcquireKit Merge Plan — Account 123456789012 → 987654321098

_Generated at (UTC): 2025-01-01T00:00:00Z_

_Schema version: `1.0`_

## Executive Summary

| Metric | Value |
|---|---|
| Total phases | 3 |
| Total duration | 3.0 weeks |
| Total tasks | 14 |
| Quick wins | 12 |

## Dependency Graph

```mermaid
flowchart TD
    subgraph Phase_1["Phase 1: Network readiness"]
        T1_1[["T1.1: Resolve: CIDR overlap (vpc/vpc): 10.0.0.0/16 (acquired) overlaps 10.0.0.0/16 (parent)"]]
        T1_2[["T1.2: Resolve: CIDR overlap (subnet/vpc): 10.0.1.0/24 (acquired) overlaps 10.0.0.0/16 (parent)"]]
        T1_3[["T1.3: Resolve: CIDR overlap (vpc/subnet): 10.0.0.0/16 (acquired) overlaps 10.0.10.0/24 (parent)"]]
        T1_4[["T1.4: Resolve: CIDR overlap (vpc/subnet): 10.0.0.0/16 (acquired) overlaps 10.0.20.0/24 (parent)"]]
        T1_5[["T1.5: Resolve: CIDR overlap (subnet/vpc): 10.0.2.0/24 (acquired) overlaps 10.0.0.0/16 (parent)"]]
        T1_6[["T1.6: Resolve: Security group sg-acq001 allows tcp/22 from 0.0.0.0/0"]]
        T1_7[["T1.7: Resolve: Security group sg-acq002 ingress tcp/443 from 10.0.0.0/16 overlaps parent VPC vpc-par-east1"]]
        T1_8[["T1.8: Resolve: Security group sg-acq003 allows tcp/8080 from 0.0.0.0/0"]]
    end
    subgraph Phase_2["Phase 2: Identity alignment"]
        T2_1[["T2.1: Resolve: Overly permissive policy 'AdministratorAccess' on IAM role 'AcmeAnalyticsRole'"]]
        T2_2[["T2.2: Resolve: External-account trust on IAM role 'AcmePartnerAuditRole' (account 999988887777)"]]
    end
    subgraph Phase_3["Phase 3: Naming and quotas"]
        T3_1[["T3.1: Resolve: Naming collision (S3 bucket): 'acme-app-logs-east-1' exists in both accounts"]]
        T3_2[["T3.2: Resolve: Naming collision (IAM role): 'AcmeAppRole' exists in both accounts"]]
        T3_3["T3.3: Resolve: Naming collision (Lambda function): 'AcmeOrderProcessor' exists in both accounts"]
        T3_4["T3.4: Resolve: Resource quota: combined AWS::EC2::EIP count (6) for region us-east-1 exceeds the default limit of 5"]
    end
    T1_8 --> T2_1
    T2_2 --> T3_1
```

## Phase Details


### Phase 1: Network readiness

**Duration:** 1.0 weeks

**Objectives:**
- Close all network readiness conflicts

#### Tasks

| Task ID | Description | Owner | Priority | Effort (h) | Dependencies |
|---|---|---|---|---|---|
| `T1.1` | Resolve: CIDR overlap (vpc/vpc): 10.0.0.0/16 (acquired) overlaps 10.0.0.0/16 (parent) | Both Teams | `CRITICAL` | 4.0 | — |
| `T1.2` | Resolve: CIDR overlap (subnet/vpc): 10.0.1.0/24 (acquired) overlaps 10.0.0.0/16 (parent) | Both Teams | `HIGH` | 4.0 | — |
| `T1.3` | Resolve: CIDR overlap (vpc/subnet): 10.0.0.0/16 (acquired) overlaps 10.0.10.0/24 (parent) | Both Teams | `HIGH` | 4.0 | — |
| `T1.4` | Resolve: CIDR overlap (vpc/subnet): 10.0.0.0/16 (acquired) overlaps 10.0.20.0/24 (parent) | Both Teams | `HIGH` | 4.0 | — |
| `T1.5` | Resolve: CIDR overlap (subnet/vpc): 10.0.2.0/24 (acquired) overlaps 10.0.0.0/16 (parent) | Both Teams | `HIGH` | 4.0 | — |
| `T1.6` | Resolve: Security group sg-acq001 allows tcp/22 from 0.0.0.0/0 | Both Teams | `CRITICAL` | 4.0 | — |
| `T1.7` | Resolve: Security group sg-acq002 ingress tcp/443 from 10.0.0.0/16 overlaps parent VPC vpc-par-east1 | Both Teams | `HIGH` | 4.0 | — |
| `T1.8` | Resolve: Security group sg-acq003 allows tcp/8080 from 0.0.0.0/0 | Both Teams | `HIGH` | 4.0 | — |

#### Risk Factors
- Demo data only; this plan is canned, not model-generated.

#### Success Criteria
- Conflict report shows no open items in this area


### Phase 2: Identity alignment

**Duration:** 1.0 weeks

**Objectives:**
- Close all identity alignment conflicts

#### Tasks

| Task ID | Description | Owner | Priority | Effort (h) | Dependencies |
|---|---|---|---|---|---|
| `T2.1` | Resolve: Overly permissive policy 'AdministratorAccess' on IAM role 'AcmeAnalyticsRole' | Both Teams | `HIGH` | 4.0 | T1.8 |
| `T2.2` | Resolve: External-account trust on IAM role 'AcmePartnerAuditRole' (account 999988887777) | Both Teams | `HIGH` | 4.0 | — |

#### Risk Factors
- Demo data only; this plan is canned, not model-generated.

#### Success Criteria
- Conflict report shows no open items in this area


### Phase 3: Naming and quotas

**Duration:** 1.0 weeks

**Objectives:**
- Close all naming and quotas conflicts

#### Tasks

| Task ID | Description | Owner | Priority | Effort (h) | Dependencies |
|---|---|---|---|---|---|
| `T3.1` | Resolve: Naming collision (S3 bucket): 'acme-app-logs-east-1' exists in both accounts | Both Teams | `CRITICAL` | 4.0 | T2.2 |
| `T3.2` | Resolve: Naming collision (IAM role): 'AcmeAppRole' exists in both accounts | Both Teams | `HIGH` | 4.0 | — |
| `T3.3` | Resolve: Naming collision (Lambda function): 'AcmeOrderProcessor' exists in both accounts | Both Teams | `MEDIUM` | 2.0 | — |
| `T3.4` | Resolve: Resource quota: combined AWS::EC2::EIP count (6) for region us-east-1 exceeds the default limit of 5 | Both Teams | `MEDIUM` | 2.0 | — |

#### Risk Factors
- Demo data only; this plan is canned, not model-generated.

#### Success Criteria
- Conflict report shows no open items in this area



## Quick Wins

Tasks flagged as quick wins (effort ≤ 8h addressing HIGH/CRITICAL findings):


| Task ID | Description | Owner | Effort (h) |
|---|---|---|---|
| `T1.1` | Resolve: CIDR overlap (vpc/vpc): 10.0.0.0/16 (acquired) overlaps 10.0.0.0/16 (parent) | Both Teams | 4.0 |
| `T1.2` | Resolve: CIDR overlap (subnet/vpc): 10.0.1.0/24 (acquired) overlaps 10.0.0.0/16 (parent) | Both Teams | 4.0 |
| `T1.3` | Resolve: CIDR overlap (vpc/subnet): 10.0.0.0/16 (acquired) overlaps 10.0.10.0/24 (parent) | Both Teams | 4.0 |
| `T1.4` | Resolve: CIDR overlap (vpc/subnet): 10.0.0.0/16 (acquired) overlaps 10.0.20.0/24 (parent) | Both Teams | 4.0 |
| `T1.5` | Resolve: CIDR overlap (subnet/vpc): 10.0.2.0/24 (acquired) overlaps 10.0.0.0/16 (parent) | Both Teams | 4.0 |
| `T1.6` | Resolve: Security group sg-acq001 allows tcp/22 from 0.0.0.0/0 | Both Teams | 4.0 |
| `T1.7` | Resolve: Security group sg-acq002 ingress tcp/443 from 10.0.0.0/16 overlaps parent VPC vpc-par-east1 | Both Teams | 4.0 |
| `T1.8` | Resolve: Security group sg-acq003 allows tcp/8080 from 0.0.0.0/0 | Both Teams | 4.0 |
| `T2.1` | Resolve: Overly permissive policy 'AdministratorAccess' on IAM role 'AcmeAnalyticsRole' | Both Teams | 4.0 |
| `T2.2` | Resolve: External-account trust on IAM role 'AcmePartnerAuditRole' (account 999988887777) | Both Teams | 4.0 |
| `T3.1` | Resolve: Naming collision (S3 bucket): 'acme-app-logs-east-1' exists in both accounts | Both Teams | 4.0 |
| `T3.2` | Resolve: Naming collision (IAM role): 'AcmeAppRole' exists in both accounts | Both Teams | 4.0 |


## Metadata

| Field | Value |
|---|---|
| Source inventory account | `123456789012` |
| Source conflict count | 14 |
| Scorecard available | Yes |
| Model ID | `demo-offline-model` |