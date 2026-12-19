# AcquireKit Conflict Report — Acquired 123456789012 → Parent 987654321098

_Analysis timestamp (UTC): 2026-12-19T04:22:04.754004Z_

_Schema version: `1.0`_

## Executive Summary

**Total conflicts:** 14

### Conflicts by severity

| Severity | Count |
|---|---|
| `CRITICAL` | 3 |
| `HIGH` | 9 |
| `MEDIUM` | 2 |

### Conflicts by type

| Conflict type | Count |
|---|---|
| CIDR Overlaps (`CIDR_OVERLAP`) | 5 |
| Naming Collisions (`NAMING_COLLISION`) | 3 |
| IAM Contradictions (`IAM_CONTRADICTION`) | 2 |
| Security Group Overlaps (`SECURITY_GROUP_OVERLAP`) | 3 |
| Resource Quota Conflicts (`RESOURCE_QUOTA`) | 1 |

## Conflicts by Type

### CIDR Overlaps (`CIDR_OVERLAP`)

5 conflict(s).

#### [CRITICAL] CIDR overlap (vpc/vpc): 10.0.0.0/16 (acquired) overlaps 10.0.0.0/16 (parent)

- **Conflict ID:** `CIDR_OVERLAP-f79065966057`
- **Severity:** `CRITICAL`
- **Acquired resource:** `vpc-acq-east1`
- **Parent resource:** `vpc-par-east1`

Acquired vpc vpc-acq-east1 uses CIDR 10.0.0.0/16 which overlaps parent vpc vpc-par-east1 CIDR 10.0.0.0/16. The shared address range is 10.0.0.0/16. Overlapping network ranges prevent the two environments from being connected via VPC peering or a transit gateway without re-addressing.

**Recommended resolution:** Acquired VPC requires full CIDR re-addressing before peering: the acquired and parent VPC address ranges overlap, so a VPC peering connection cannot be established until one side is renumbered onto a non-overlapping CIDR block.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `acquired_cidr` | 10.0.0.0/16 |
| `acquired_region` | us-east-1 |
| `level` | vpc/vpc |
| `overlap_range` | 10.0.0.0/16 |
| `parent_cidr` | 10.0.0.0/16 |
| `parent_region` | us-east-1 |
</details>

#### [HIGH] CIDR overlap (subnet/vpc): 10.0.1.0/24 (acquired) overlaps 10.0.0.0/16 (parent)

- **Conflict ID:** `CIDR_OVERLAP-61b7ade8a9fe`
- **Severity:** `HIGH`
- **Acquired resource:** `subnet-acq-east1a`
- **Parent resource:** `vpc-par-east1`

Acquired subnet subnet-acq-east1a uses CIDR 10.0.1.0/24 which overlaps parent vpc vpc-par-east1 CIDR 10.0.0.0/16. The shared address range is 10.0.1.0/24. Overlapping network ranges prevent the two environments from being connected via VPC peering or a transit gateway without re-addressing.

**Recommended resolution:** Subnet-level re-addressing or VPC segmentation is required before peering: re-number the overlapping subnet(s) onto a non-overlapping range, or segment the affected workloads into a separate VPC, so routing between the connected networks stays unambiguous.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `acquired_cidr` | 10.0.1.0/24 |
| `acquired_region` | us-east-1 |
| `level` | subnet/vpc |
| `overlap_range` | 10.0.1.0/24 |
| `parent_cidr` | 10.0.0.0/16 |
| `parent_region` | us-east-1 |
</details>

#### [HIGH] CIDR overlap (vpc/subnet): 10.0.0.0/16 (acquired) overlaps 10.0.10.0/24 (parent)

- **Conflict ID:** `CIDR_OVERLAP-921f2152df8a`
- **Severity:** `HIGH`
- **Acquired resource:** `vpc-acq-east1`
- **Parent resource:** `subnet-par-east1a`

Acquired vpc vpc-acq-east1 uses CIDR 10.0.0.0/16 which overlaps parent subnet subnet-par-east1a CIDR 10.0.10.0/24. The shared address range is 10.0.10.0/24. Overlapping network ranges prevent the two environments from being connected via VPC peering or a transit gateway without re-addressing.

**Recommended resolution:** Subnet-level re-addressing or VPC segmentation is required before peering: re-number the overlapping subnet(s) onto a non-overlapping range, or segment the affected workloads into a separate VPC, so routing between the connected networks stays unambiguous.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `acquired_cidr` | 10.0.0.0/16 |
| `acquired_region` | us-east-1 |
| `level` | vpc/subnet |
| `overlap_range` | 10.0.10.0/24 |
| `parent_cidr` | 10.0.10.0/24 |
| `parent_region` | us-east-1 |
</details>

#### [HIGH] CIDR overlap (vpc/subnet): 10.0.0.0/16 (acquired) overlaps 10.0.20.0/24 (parent)

- **Conflict ID:** `CIDR_OVERLAP-98bb1a2db286`
- **Severity:** `HIGH`
- **Acquired resource:** `vpc-acq-east1`
- **Parent resource:** `subnet-par-east1b`

Acquired vpc vpc-acq-east1 uses CIDR 10.0.0.0/16 which overlaps parent subnet subnet-par-east1b CIDR 10.0.20.0/24. The shared address range is 10.0.20.0/24. Overlapping network ranges prevent the two environments from being connected via VPC peering or a transit gateway without re-addressing.

**Recommended resolution:** Subnet-level re-addressing or VPC segmentation is required before peering: re-number the overlapping subnet(s) onto a non-overlapping range, or segment the affected workloads into a separate VPC, so routing between the connected networks stays unambiguous.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `acquired_cidr` | 10.0.0.0/16 |
| `acquired_region` | us-east-1 |
| `level` | vpc/subnet |
| `overlap_range` | 10.0.20.0/24 |
| `parent_cidr` | 10.0.20.0/24 |
| `parent_region` | us-east-1 |
</details>

#### [HIGH] CIDR overlap (subnet/vpc): 10.0.2.0/24 (acquired) overlaps 10.0.0.0/16 (parent)

- **Conflict ID:** `CIDR_OVERLAP-e019906e04c7`
- **Severity:** `HIGH`
- **Acquired resource:** `subnet-acq-east1b`
- **Parent resource:** `vpc-par-east1`

Acquired subnet subnet-acq-east1b uses CIDR 10.0.2.0/24 which overlaps parent vpc vpc-par-east1 CIDR 10.0.0.0/16. The shared address range is 10.0.2.0/24. Overlapping network ranges prevent the two environments from being connected via VPC peering or a transit gateway without re-addressing.

**Recommended resolution:** Subnet-level re-addressing or VPC segmentation is required before peering: re-number the overlapping subnet(s) onto a non-overlapping range, or segment the affected workloads into a separate VPC, so routing between the connected networks stays unambiguous.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `acquired_cidr` | 10.0.2.0/24 |
| `acquired_region` | us-east-1 |
| `level` | subnet/vpc |
| `overlap_range` | 10.0.2.0/24 |
| `parent_cidr` | 10.0.0.0/16 |
| `parent_region` | us-east-1 |
</details>

### Naming Collisions (`NAMING_COLLISION`)

3 conflict(s).

#### [CRITICAL] Naming collision (S3 bucket): 'acme-app-logs-east-1' exists in both accounts

- **Conflict ID:** `NAMING_COLLISION-a64a3bf91e4c`
- **Severity:** `CRITICAL`
- **Acquired resource:** `arn:aws:s3:::acme-app-logs-east-1`
- **Parent resource:** `arn:aws:s3:::acme-app-logs-east-1`

The S3 bucket name 'acme-app-logs-east-1' is present in both the acquired and parent accounts. Acquired resource arn:aws:s3:::acme-app-logs-east-1 collides with parent resource arn:aws:s3:::acme-app-logs-east-1. The duplicate name must be resolved before the accounts are merged.

**Recommended resolution:** Apply a naming prefix convention before integration: rename the acquired S3 bucket to 'acquired-acme-app-logs-east-1' (or adopt an equivalent namespace strategy) so the acquired and parent resources no longer collide.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `acquired_arn` | arn:aws:s3:::acme-app-logs-east-1 |
| `acquired_resource_id` | acme-app-logs-east-1 |
| `colliding_name` | acme-app-logs-east-1 |
| `parent_arn` | arn:aws:s3:::acme-app-logs-east-1 |
| `parent_resource_id` | acme-app-logs-east-1 |
| `resource_class` | S3 bucket |
</details>

#### [HIGH] Naming collision (IAM role): 'AcmeAppRole' exists in both accounts

- **Conflict ID:** `NAMING_COLLISION-e2e10b85e1f1`
- **Severity:** `HIGH`
- **Acquired resource:** `arn:aws:iam::123456789012:role/AcmeAppRole`
- **Parent resource:** `arn:aws:iam::987654321098:role/AcmeAppRole`

The IAM role name 'AcmeAppRole' is present in both the acquired and parent accounts. Acquired resource arn:aws:iam::123456789012:role/AcmeAppRole collides with parent resource arn:aws:iam::987654321098:role/AcmeAppRole. The duplicate name must be resolved before the accounts are merged.

**Recommended resolution:** Apply a naming prefix convention before integration: rename the acquired IAM role to 'acquired-AcmeAppRole' (or adopt an equivalent namespace strategy) so the acquired and parent resources no longer collide.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `acquired_arn` | arn:aws:iam::123456789012:role/AcmeAppRole |
| `acquired_resource_id` | AcmeAppRole |
| `colliding_name` | AcmeAppRole |
| `parent_arn` | arn:aws:iam::987654321098:role/AcmeAppRole |
| `parent_resource_id` | AcmeAppRole |
| `resource_class` | IAM role |
</details>

#### [MEDIUM] Naming collision (Lambda function): 'AcmeOrderProcessor' exists in both accounts

- **Conflict ID:** `NAMING_COLLISION-bfd8e6a058b2`
- **Severity:** `MEDIUM`
- **Acquired resource:** `arn:aws:lambda:us-east-1:123456789012:function:AcmeOrderProcessor`
- **Parent resource:** `arn:aws:lambda:us-east-1:987654321098:function:AcmeOrderProcessor`

The Lambda function name 'AcmeOrderProcessor' is present in both the acquired and parent accounts. Acquired resource arn:aws:lambda:us-east-1:123456789012:function:AcmeOrderProcessor collides with parent resource arn:aws:lambda:us-east-1:987654321098:function:AcmeOrderProcessor. The duplicate name must be resolved before the accounts are merged.

**Recommended resolution:** Apply a naming prefix convention before integration: rename the acquired Lambda function to 'acquired-AcmeOrderProcessor' (or adopt an equivalent namespace strategy) so the acquired and parent resources no longer collide.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `acquired_arn` | arn:aws:lambda:us-east-1:123456789012:function:AcmeOrderProcessor |
| `acquired_resource_id` | AcmeOrderProcessor |
| `colliding_name` | AcmeOrderProcessor |
| `parent_arn` | arn:aws:lambda:us-east-1:987654321098:function:AcmeOrderProcessor |
| `parent_resource_id` | AcmeOrderProcessor |
| `region` | us-east-1 |
| `resource_class` | Lambda function |
</details>

### IAM Contradictions (`IAM_CONTRADICTION`)

2 conflict(s).

#### [HIGH] Overly permissive policy 'AdministratorAccess' on IAM role 'AcmeAnalyticsRole'

- **Conflict ID:** `IAM_CONTRADICTION-aacab84d135b`
- **Severity:** `HIGH`
- **Acquired resource:** `arn:aws:iam::123456789012:role/AcmeAnalyticsRole`
- **Parent resource:** _n/a_

Acquired IAM role 'AcmeAnalyticsRole' (arn:aws:iam::123456789012:role/AcmeAnalyticsRole) has the overly permissive managed policy 'AdministratorAccess' attached (arn:aws:iam::aws:policy/AdministratorAccess). Broad administrative grants contradict least-privilege standards and should be scoped down before integration.

**Recommended resolution:** Scope role 'AcmeAnalyticsRole' down to least-privilege: replace 'AdministratorAccess' with a policy granting only the specific actions and resources the role actually needs.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `contradiction` | overly_permissive_policy |
| `offending_clause` | attached managed policy AdministratorAccess |
| `policy_arn` | arn:aws:iam::aws:policy/AdministratorAccess |
| `policy_name` | AdministratorAccess |
| `role_arn` | arn:aws:iam::123456789012:role/AcmeAnalyticsRole |
| `role_name` | AcmeAnalyticsRole |
</details>

#### [HIGH] External-account trust on IAM role 'AcmePartnerAuditRole' (account 999988887777)

- **Conflict ID:** `IAM_CONTRADICTION-ed8748dda549`
- **Severity:** `HIGH`
- **Acquired resource:** `arn:aws:iam::123456789012:role/AcmePartnerAuditRole`
- **Parent resource:** _n/a_

Acquired IAM role 'AcmePartnerAuditRole' (arn:aws:iam::123456789012:role/AcmePartnerAuditRole) trusts AWS account 999988887777, which is outside both the acquired (123456789012) and parent (987654321098) accounts. This pre-existing third-party trust relationship should be reviewed and re-authorized (or removed) before the accounts are integrated.

**Recommended resolution:** Confirm whether external account 999988887777 still requires access. If so, re-document and constrain the trust (add an ExternalId / condition keys); otherwise remove the external principal from role 'AcmePartnerAuditRole' before integration.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `contradiction` | external_account_trust |
| `external_account_id` | 999988887777 |
| `offending_clause` | trust policy Allow to AWS account 999988887777 |
| `role_arn` | arn:aws:iam::123456789012:role/AcmePartnerAuditRole |
| `role_name` | AcmePartnerAuditRole |
</details>

### Security Group Overlaps (`SECURITY_GROUP_OVERLAP`)

3 conflict(s).

#### [CRITICAL] Security group sg-acq001 allows tcp/22 from 0.0.0.0/0

- **Conflict ID:** `SECURITY_GROUP_OVERLAP-cdf664b0faa0`
- **Severity:** `CRITICAL`
- **Acquired resource:** `sg-acq001`
- **Parent resource:** _n/a_

Acquired security group sg-acq001 (VPC vpc-acq-east1) has an ingress rule allowing tcp/22 from 0.0.0.0/0 (all IPv4 traffic). The exposed range includes a sensitive administration/database port (one of 22, 3389, 3306, 5432, 1433, 27017, 6379), so peering would expose critical services to the entire internet.

**Recommended resolution:** Restrict the source CIDR on security group sg-acq001 from 0.0.0.0/0 to the specific required ranges (e.g. the parent VPC or trusted office CIDRs) before peering, and narrow the port range to only the ports the workload requires.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `from_port` | 22 |
| `protocol` | tcp |
| `rule` | open_to_world |
| `security_group_id` | sg-acq001 |
| `sensitive_port` | True |
| `source_cidr` | 0.0.0.0/0 |
| `to_port` | 22 |
| `vpc_id` | vpc-acq-east1 |
</details>

#### [HIGH] Security group sg-acq002 ingress tcp/443 from 10.0.0.0/16 overlaps parent VPC vpc-par-east1

- **Conflict ID:** `SECURITY_GROUP_OVERLAP-316b26563297`
- **Severity:** `HIGH`
- **Acquired resource:** `sg-acq002`
- **Parent resource:** `vpc-par-east1`

Acquired security group sg-acq002 (VPC vpc-acq-east1) allows tcp/443 ingress from 10.0.0.0/16, which overlaps parent VPC vpc-par-east1 CIDR 10.0.0.0/16. No parent security group has a matching ingress allowance for this range, so peering the VPCs would grant the acquired side inbound access the parent does not reciprocally permit.

**Recommended resolution:** Restrict the source CIDR on security group sg-acq002 to the specific required ranges before peering, or add a matching scoped ingress allowance on the parent side, so cross-VPC access is explicit and symmetric rather than implicit.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `from_port` | 443 |
| `parent_vpc_cidr` | 10.0.0.0/16 |
| `parent_vpc_id` | vpc-par-east1 |
| `protocol` | tcp |
| `rule` | cross_vpc_overlap_no_allowance |
| `security_group_id` | sg-acq002 |
| `source_cidr` | 10.0.0.0/16 |
| `to_port` | 443 |
| `vpc_id` | vpc-acq-east1 |
</details>

#### [HIGH] Security group sg-acq003 allows tcp/8080 from 0.0.0.0/0

- **Conflict ID:** `SECURITY_GROUP_OVERLAP-ed6947f4c8bd`
- **Severity:** `HIGH`
- **Acquired resource:** `sg-acq003`
- **Parent resource:** _n/a_

Acquired security group sg-acq003 (VPC vpc-acq-west2) has an ingress rule allowing tcp/8080 from 0.0.0.0/0 (all IPv4 traffic). Peering would expose the parent network to unrestricted inbound access on these ports.

**Recommended resolution:** Restrict the source CIDR on security group sg-acq003 from 0.0.0.0/0 to the specific required ranges (e.g. the parent VPC or trusted office CIDRs) before peering, and narrow the port range to only the ports the workload requires.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `from_port` | 8080 |
| `protocol` | tcp |
| `rule` | open_to_world |
| `security_group_id` | sg-acq003 |
| `sensitive_port` | False |
| `source_cidr` | 0.0.0.0/0 |
| `to_port` | 8080 |
| `vpc_id` | vpc-acq-west2 |
</details>

### Resource Quota Conflicts (`RESOURCE_QUOTA`)

1 conflict(s).

#### [MEDIUM] Resource quota: combined AWS::EC2::EIP count (6) for region us-east-1 exceeds the default limit of 5

- **Conflict ID:** `RESOURCE_QUOTA-4a37dec22a5e`
- **Severity:** `MEDIUM`
- **Acquired resource:** `123456789012`
- **Parent resource:** `987654321098`

Consolidating the two accounts would put 6 AWS::EC2::EIP resources in region us-east-1 (2 from the acquired account, 4 from the parent account), exceeding the default AWS quota of 5. A service quota increase is required before migration to avoid hitting the limit.

**Recommended resolution:** Request a service quota increase for AWS::EC2::EIP via AWS Service Quotas before migration: the combined region us-east-1 count (6) exceeds the default limit of 5. Plan the increase ahead of consolidation so the migration is not blocked by the quota.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `acquired_count` | 2 |
| `combined_count` | 6 |
| `default_limit` | 5 |
| `parent_count` | 4 |
| `resource_type` | AWS::EC2::EIP |
| `scope` | region us-east-1 |
</details>

