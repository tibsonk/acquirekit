# AcquireKit Integration Tracker — 123456789012

_Polled at (UTC): 2026-12-19T04:22:04.778974Z_

_Schema version: `1.0`_

## Executive Summary

**Completion: 0.0%**

| Status | Count |
|---|---|
| COMPLETED | 0 |
| IN_PROGRESS | 0 |
| NOT_STARTED | 12 |
| BLOCKED | 2 |
| **Total** | **14** |

## Task Progress by Phase

### Phase 1

| Task ID | Description | Status | Mapped Rules | Compliance |
|---|---|---|---|---|
| T1.1 | Resolve: CIDR overlap (vpc/vpc): 10.0.0.0/16 (acquired) overlaps 10.0.0.0/16 (parent) | NOT_STARTED | securityhub-vpc-flow-logs-enabled, securityhub-vpc-default-security-group-closed | — |
| T1.2 | Resolve: CIDR overlap (subnet/vpc): 10.0.1.0/24 (acquired) overlaps 10.0.0.0/16 (parent) | NOT_STARTED | securityhub-vpc-flow-logs-enabled, securityhub-vpc-default-security-group-closed | — |
| T1.3 | Resolve: CIDR overlap (vpc/subnet): 10.0.0.0/16 (acquired) overlaps 10.0.10.0/24 (parent) | NOT_STARTED | securityhub-vpc-flow-logs-enabled, securityhub-vpc-default-security-group-closed | — |
| T1.4 | Resolve: CIDR overlap (vpc/subnet): 10.0.0.0/16 (acquired) overlaps 10.0.20.0/24 (parent) | NOT_STARTED | securityhub-vpc-flow-logs-enabled, securityhub-vpc-default-security-group-closed | — |
| T1.5 | Resolve: CIDR overlap (subnet/vpc): 10.0.2.0/24 (acquired) overlaps 10.0.0.0/16 (parent) | NOT_STARTED | securityhub-vpc-flow-logs-enabled, securityhub-vpc-default-security-group-closed | — |
| T1.6 | Resolve: Security group sg-acq001 allows tcp/22 from 0.0.0.0/0 | NOT_STARTED | securityhub-restricted-ssh, securityhub-vpc-sg-open-only-to-authorized-ports | — |
| T1.7 | Resolve: Security group sg-acq002 ingress tcp/443 from 10.0.0.0/16 overlaps parent VPC vpc-par-east1 | NOT_STARTED | securityhub-restricted-ssh, securityhub-vpc-sg-open-only-to-authorized-ports, securityhub-vpc-flow-logs-enabled | — |
| T1.8 | Resolve: Security group sg-acq003 allows tcp/8080 from 0.0.0.0/0 | NOT_STARTED | securityhub-restricted-ssh, securityhub-vpc-sg-open-only-to-authorized-ports | — |

### Phase 2

| Task ID | Description | Status | Mapped Rules | Compliance |
|---|---|---|---|---|
| T2.1 | Resolve: Overly permissive policy 'AdministratorAccess' on IAM role 'AcmeAnalyticsRole' | BLOCKED | securityhub-iam-policy-no-statements-with-admin-access, securityhub-iam-no-inline-policy-check | — |
| T2.2 | Resolve: External-account trust on IAM role 'AcmePartnerAuditRole' (account 999988887777) | NOT_STARTED | securityhub-iam-policy-no-statements-with-admin-access, securityhub-iam-no-inline-policy-check | — |

### Phase 3

| Task ID | Description | Status | Mapped Rules | Compliance |
|---|---|---|---|---|
| T3.1 | Resolve: Naming collision (S3 bucket): 'acme-app-logs-east-1' exists in both accounts | BLOCKED | — | — |
| T3.2 | Resolve: Naming collision (IAM role): 'AcmeAppRole' exists in both accounts | NOT_STARTED | securityhub-iam-policy-no-statements-with-admin-access, securityhub-iam-no-inline-policy-check | — |
| T3.3 | Resolve: Naming collision (Lambda function): 'AcmeOrderProcessor' exists in both accounts | NOT_STARTED | — | — |
| T3.4 | Resolve: Resource quota: combined AWS::EC2::EIP count (6) for region us-east-1 exceeds the default limit of 5 | NOT_STARTED | — | — |


## Blockers

2 task(s) currently blocked.

| Blocked Task | Blocking Dependencies | Reason |
|---|---|---|
| T2.1 | T1.8 | Depends on incomplete tasks: ['T1.8'] |
| T3.1 | T2.2 | Depends on incomplete tasks: ['T2.2'] |

**Recommended actions:**
- Unblock `T2.1` by completing: T1.8
- Unblock `T3.1` by completing: T2.2