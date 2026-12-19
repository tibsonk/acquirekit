# AcquireKit Security Posture Scorecard — Account 123456789012

_Assessment timestamp (UTC): 2026-12-19T03:24:54.919478Z_

_Schema version: `1.0`_

_Inventory: `demo-output/inventory.json`_ | _Baseline: `src/baselines/security_baseline.json`_

## Executive Summary

**Total gaps:** 36

**Overall risk rating:** `CRITICAL`

### Gaps by severity

| Severity | Count |
|---|---|
| `CRITICAL` | 7 |
| `HIGH` | 9 |
| `MEDIUM` | 20 |

### Gaps by dimension

| Dimension | Count |
|---|---|
| IAM | 9 |
| Encryption | 4 |
| Network | 2 |
| Logging | 3 |
| Tagging | 10 |
| Data Protection | 4 |
| Incident Response | 2 |
| Compliance | 2 |

## Findings by Dimension

### IAM

9 gap(s) detected.

#### `CRITICAL` IAM role 'AcmeAnalyticsRole' has policies with wildcard actions ('Action': '*').

- **Gap ID:** `27a00291b88e96d3`
- **Severity:** `CRITICAL`
- **Resource:** `arn:aws:iam::123456789012:role/AcmeAnalyticsRole`
- **Current state:** Role 'AcmeAnalyticsRole' has policies granting all actions via '*'.
- **Required state:** No IAM policies should use wildcard actions
- **Estimated effort:** 2.0h

**Remediation:** Replace wildcard action with explicit, least-privilege action list. Use IAM Access Analyzer to identify used actions.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | wildcard_actions |
| `role_name` | AcmeAnalyticsRole |
</details>

#### `HIGH` IAM role 'AcmeAnalyticsRole' does not enforce MFA in its trust policy.

- **Gap ID:** `75029a78f073a78f`
- **Severity:** `HIGH`
- **Resource:** `arn:aws:iam::123456789012:role/AcmeAnalyticsRole`
- **Current state:** Role 'AcmeAnalyticsRole' trust policy does not require MFA for assumption.
- **Required state:** All IAM users have MFA enabled
- **Estimated effort:** 0.5h

**Remediation:** Add an MFA condition (aws:MultiFactorAuthPresent) to the role's trust policy.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | mfa_enforcement |
| `role_name` | AcmeAnalyticsRole |
</details>

#### `HIGH` IAM role 'AcmeAppRole' does not enforce MFA in its trust policy.

- **Gap ID:** `a947cc5ab6361fe2`
- **Severity:** `HIGH`
- **Resource:** `arn:aws:iam::123456789012:role/AcmeAppRole`
- **Current state:** Role 'AcmeAppRole' trust policy does not require MFA for assumption.
- **Required state:** All IAM users have MFA enabled
- **Estimated effort:** 0.5h

**Remediation:** Add an MFA condition (aws:MultiFactorAuthPresent) to the role's trust policy.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | mfa_enforcement |
| `role_name` | AcmeAppRole |
</details>

#### `HIGH` IAM role 'AcmePartnerAuditRole' does not enforce MFA in its trust policy.

- **Gap ID:** `cb5f66d4116805f9`
- **Severity:** `HIGH`
- **Resource:** `arn:aws:iam::123456789012:role/AcmePartnerAuditRole`
- **Current state:** Role 'AcmePartnerAuditRole' trust policy does not require MFA for assumption.
- **Required state:** All IAM users have MFA enabled
- **Estimated effort:** 0.5h

**Remediation:** Add an MFA condition (aws:MultiFactorAuthPresent) to the role's trust policy.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | mfa_enforcement |
| `role_name` | AcmePartnerAuditRole |
</details>

#### `MEDIUM` IAM role 'AcmeEc2Role' has stale credentials (never used since last use).

- **Gap ID:** `61b1d7555f2e8110`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:iam::123456789012:role/AcmeEc2Role`
- **Current state:** Role 'AcmeEc2Role' last used never used ago.
- **Required state:** All credentials used within 90 days or deactivated
- **Estimated effort:** 1.0h

**Remediation:** Review whether this role is still needed. If not, delete it. If so, rotate its credentials and document the use case.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | stale_credentials |
| `days_since_last_use` | never used |
| `role_name` | AcmeEc2Role |
</details>

#### `MEDIUM` IAM role 'AcmeLambdaRole' has stale credentials (never used since last use).

- **Gap ID:** `c7eedc0ecb44f6c4`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:iam::123456789012:role/AcmeLambdaRole`
- **Current state:** Role 'AcmeLambdaRole' last used never used ago.
- **Required state:** All credentials used within 90 days or deactivated
- **Estimated effort:** 1.0h

**Remediation:** Review whether this role is still needed. If not, delete it. If so, rotate its credentials and document the use case.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | stale_credentials |
| `days_since_last_use` | never used |
| `role_name` | AcmeLambdaRole |
</details>

#### `MEDIUM` IAM role 'AcmePartnerAuditRole' has stale credentials (never used since last use).

- **Gap ID:** `ded7e41b92353610`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:iam::123456789012:role/AcmePartnerAuditRole`
- **Current state:** Role 'AcmePartnerAuditRole' last used never used ago.
- **Required state:** All credentials used within 90 days or deactivated
- **Estimated effort:** 1.0h

**Remediation:** Review whether this role is still needed. If not, delete it. If so, rotate its credentials and document the use case.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | stale_credentials |
| `days_since_last_use` | never used |
| `role_name` | AcmePartnerAuditRole |
</details>

#### `MEDIUM` IAM role 'AcmeAppRole' has stale credentials (never used since last use).

- **Gap ID:** `df2843cc5c79da83`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:iam::123456789012:role/AcmeAppRole`
- **Current state:** Role 'AcmeAppRole' last used never used ago.
- **Required state:** All credentials used within 90 days or deactivated
- **Estimated effort:** 1.0h

**Remediation:** Review whether this role is still needed. If not, delete it. If so, rotate its credentials and document the use case.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | stale_credentials |
| `days_since_last_use` | never used |
| `role_name` | AcmeAppRole |
</details>

#### `MEDIUM` IAM role 'AcmeAnalyticsRole' has stale credentials (never used since last use).

- **Gap ID:** `ffcaba68f6abbd24`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:iam::123456789012:role/AcmeAnalyticsRole`
- **Current state:** Role 'AcmeAnalyticsRole' last used never used ago.
- **Required state:** All credentials used within 90 days or deactivated
- **Estimated effort:** 1.0h

**Remediation:** Review whether this role is still needed. If not, delete it. If so, rotate its credentials and document the use case.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | stale_credentials |
| `days_since_last_use` | never used |
| `role_name` | AcmeAnalyticsRole |
</details>

### Encryption

4 gap(s) detected.

#### `MEDIUM` S3 bucket 'acme-app-logs-east-1' does not have default encryption enabled.

- **Gap ID:** `207bf4013c011c5b`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:s3:::acme-app-logs-east-1`
- **Current state:** S3 bucket 'acme-app-logs-east-1' has no default encryption configuration.
- **Required state:** All S3 buckets have default encryption enabled
- **Estimated effort:** 0.5h

**Remediation:** Enable default encryption on the bucket using SSE-S3 (AES-256) or SSE-KMS. Use aws s3api put-bucket-encryption to apply.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `bucket_name` | acme-app-logs-east-1 |
| `check_type` | s3_encryption |
</details>

#### `MEDIUM` S3 bucket 'acme-shared-with-partner-east-1' does not have default encryption enabled.

- **Gap ID:** `32998c146b5bbc57`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:s3:::acme-shared-with-partner-east-1`
- **Current state:** S3 bucket 'acme-shared-with-partner-east-1' has no default encryption configuration.
- **Required state:** All S3 buckets have default encryption enabled
- **Estimated effort:** 0.5h

**Remediation:** Enable default encryption on the bucket using SSE-S3 (AES-256) or SSE-KMS. Use aws s3api put-bucket-encryption to apply.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `bucket_name` | acme-shared-with-partner-east-1 |
| `check_type` | s3_encryption |
</details>

#### `MEDIUM` S3 bucket 'acme-data-archive-west-2' does not have default encryption enabled.

- **Gap ID:** `70e023b2b91ea642`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:s3:::acme-data-archive-west-2`
- **Current state:** S3 bucket 'acme-data-archive-west-2' has no default encryption configuration.
- **Required state:** All S3 buckets have default encryption enabled
- **Estimated effort:** 0.5h

**Remediation:** Enable default encryption on the bucket using SSE-S3 (AES-256) or SSE-KMS. Use aws s3api put-bucket-encryption to apply.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `bucket_name` | acme-data-archive-west-2 |
| `check_type` | s3_encryption |
</details>

#### `MEDIUM` S3 bucket 'acme-backups-west-2' does not have default encryption enabled.

- **Gap ID:** `e8fbba9f859b7063`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:s3:::acme-backups-west-2`
- **Current state:** S3 bucket 'acme-backups-west-2' has no default encryption configuration.
- **Required state:** All S3 buckets have default encryption enabled
- **Estimated effort:** 0.5h

**Remediation:** Enable default encryption on the bucket using SSE-S3 (AES-256) or SSE-KMS. Use aws s3api put-bucket-encryption to apply.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `bucket_name` | acme-backups-west-2 |
| `check_type` | s3_encryption |
</details>

### Network

2 gap(s) detected.

#### `CRITICAL` Security group 'sg-acq001' allows unrestricted ingress (0.0.0.0/0) on sensitive port(s) 22.

- **Gap ID:** `2afb83e37e6e9cf8`
- **Severity:** `CRITICAL`
- **Resource:** `sg-acq001`
- **Current state:** Security group 'sg-acq001' has inbound rule allowing 0.0.0.0/0 on port(s) 22.
- **Required state:** No unrestricted ingress on sensitive ports
- **Estimated effort:** 1.0h

**Remediation:** Restrict the ingress rule to specific CIDR blocks or security groups that require access. For SSH (22), use a bastion host or AWS Systems Manager Session Manager instead.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | unrestricted_ingress_sensitive |
| `cidr` | 0.0.0.0/0 |
| `from_port` | 22 |
| `security_group_id` | sg-acq001 |
| `to_port` | 22 |
</details>

#### `HIGH` Security group 'sg-acq003' allows unrestricted ingress (0.0.0.0/0) on port(s) 8080.

- **Gap ID:** `c6d78dfc88a0b811`
- **Severity:** `HIGH`
- **Resource:** `sg-acq003`
- **Current state:** Security group 'sg-acq003' has inbound rule allowing 0.0.0.0/0 on port(s) 8080.
- **Required state:** No unrestricted ingress from 0.0.0.0/0 on any port
- **Estimated effort:** 1.0h

**Remediation:** Restrict the ingress rule to specific CIDR blocks or security groups that require access. Use VPC endpoints for AWS service access where possible.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | unrestricted_ingress_other |
| `cidr` | 0.0.0.0/0 |
| `from_port` | 8080 |
| `security_group_id` | sg-acq003 |
| `to_port` | 8080 |
</details>

### Logging

3 gap(s) detected.

#### `CRITICAL` No CloudTrail trail detected in the account. Audit logging is not configured.

- **Gap ID:** `5165028d584c97bd`
- **Severity:** `CRITICAL`
- **Resource:** `123456789012`
- **Current state:** No AWS::CloudTrail::Trail resource found in the environment inventory.
- **Required state:** CloudTrail enabled with multi-region trail
- **Estimated effort:** 1.0h

**Remediation:** Enable CloudTrail with a multi-region trail and configure log file validation. Store logs in an S3 bucket with appropriate lifecycle policies.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | cloudtrail_enabled |
</details>

#### `HIGH` VPC 'vpc-acq-west2' does not have VPC Flow Logs enabled.

- **Gap ID:** `3a7237911519c147`
- **Severity:** `HIGH`
- **Resource:** `vpc-acq-west2`
- **Current state:** VPC 'vpc-acq-west2' in region 'us-west-2' has no associated AWS::EC2::FlowLog resource.
- **Required state:** All VPCs have Flow Logs enabled
- **Estimated effort:** 0.5h

**Remediation:** Enable VPC Flow Logs for this VPC. Configure delivery to CloudWatch Logs or S3 for network traffic analysis.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | vpc_flow_logs |
| `region` | us-west-2 |
| `vpc_id` | vpc-acq-west2 |
</details>

#### `HIGH` VPC 'vpc-acq-east1' does not have VPC Flow Logs enabled.

- **Gap ID:** `9d3daeb8bec9b49b`
- **Severity:** `HIGH`
- **Resource:** `vpc-acq-east1`
- **Current state:** VPC 'vpc-acq-east1' in region 'us-east-1' has no associated AWS::EC2::FlowLog resource.
- **Required state:** All VPCs have Flow Logs enabled
- **Estimated effort:** 0.5h

**Remediation:** Enable VPC Flow Logs for this VPC. Configure delivery to CloudWatch Logs or S3 for network traffic analysis.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | vpc_flow_logs |
| `region` | us-east-1 |
| `vpc_id` | vpc-acq-east1 |
</details>

### Tagging

10 gap(s) detected.

#### `MEDIUM` Resource 'AcmeOrderProcessor' (AWS::Lambda::Function) is missing required tags: Environment, Owner, CostCenter.

- **Gap ID:** `1b819dbb71dd9287`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:lambda:us-east-1:123456789012:function:AcmeOrderProcessor`
- **Current state:** Resource 'AcmeOrderProcessor' has tags: (none). Missing: ['Environment', 'Owner', 'CostCenter'].
- **Required state:** All resources have required tags: Environment, Owner, CostCenter
- **Estimated effort:** 0.25h

**Remediation:** Add the missing tags (Environment, Owner, CostCenter) to resource 'AcmeOrderProcessor'. Use AWS Tag Editor for bulk tagging operations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | missing_required_tags |
| `missing_tags` | ['Environment', 'Owner', 'CostCenter'] |
| `resource_type` | AWS::Lambda::Function |
</details>

#### `MEDIUM` Resource 'acme-backups-west-2' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter.

- **Gap ID:** `23b1aa8434c647a9`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:s3:::acme-backups-west-2`
- **Current state:** Resource 'acme-backups-west-2' has tags: (none). Missing: ['Environment', 'Owner', 'CostCenter'].
- **Required state:** All resources have required tags: Environment, Owner, CostCenter
- **Estimated effort:** 0.25h

**Remediation:** Add the missing tags (Environment, Owner, CostCenter) to resource 'acme-backups-west-2'. Use AWS Tag Editor for bulk tagging operations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | missing_required_tags |
| `missing_tags` | ['Environment', 'Owner', 'CostCenter'] |
| `resource_type` | AWS::S3::Bucket |
</details>

#### `MEDIUM` Resource 'acme-app-logs-east-1' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter.

- **Gap ID:** `59a3432e6a5c269d`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:s3:::acme-app-logs-east-1`
- **Current state:** Resource 'acme-app-logs-east-1' has tags: (none). Missing: ['Environment', 'Owner', 'CostCenter'].
- **Required state:** All resources have required tags: Environment, Owner, CostCenter
- **Estimated effort:** 0.25h

**Remediation:** Add the missing tags (Environment, Owner, CostCenter) to resource 'acme-app-logs-east-1'. Use AWS Tag Editor for bulk tagging operations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | missing_required_tags |
| `missing_tags` | ['Environment', 'Owner', 'CostCenter'] |
| `resource_type` | AWS::S3::Bucket |
</details>

#### `MEDIUM` Resource 'sg-acq003' (AWS::EC2::SecurityGroup) is missing required tags: Environment, Owner, CostCenter.

- **Gap ID:** `5f16545f1b9f532e`
- **Severity:** `MEDIUM`
- **Resource:** `sg-acq003`
- **Current state:** Resource 'sg-acq003' has tags: (none). Missing: ['Environment', 'Owner', 'CostCenter'].
- **Required state:** All resources have required tags: Environment, Owner, CostCenter
- **Estimated effort:** 0.25h

**Remediation:** Add the missing tags (Environment, Owner, CostCenter) to resource 'sg-acq003'. Use AWS Tag Editor for bulk tagging operations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | missing_required_tags |
| `missing_tags` | ['Environment', 'Owner', 'CostCenter'] |
| `resource_type` | AWS::EC2::SecurityGroup |
</details>

#### `MEDIUM` Resource 'sg-acq002' (AWS::EC2::SecurityGroup) is missing required tags: Environment, Owner, CostCenter.

- **Gap ID:** `630002f14d8eee7b`
- **Severity:** `MEDIUM`
- **Resource:** `sg-acq002`
- **Current state:** Resource 'sg-acq002' has tags: (none). Missing: ['Environment', 'Owner', 'CostCenter'].
- **Required state:** All resources have required tags: Environment, Owner, CostCenter
- **Estimated effort:** 0.25h

**Remediation:** Add the missing tags (Environment, Owner, CostCenter) to resource 'sg-acq002'. Use AWS Tag Editor for bulk tagging operations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | missing_required_tags |
| `missing_tags` | ['Environment', 'Owner', 'CostCenter'] |
| `resource_type` | AWS::EC2::SecurityGroup |
</details>

#### `MEDIUM` Resource 'sg-acq001' (AWS::EC2::SecurityGroup) is missing required tags: Environment, Owner, CostCenter.

- **Gap ID:** `66ffe837a831c210`
- **Severity:** `MEDIUM`
- **Resource:** `sg-acq001`
- **Current state:** Resource 'sg-acq001' has tags: (none). Missing: ['Environment', 'Owner', 'CostCenter'].
- **Required state:** All resources have required tags: Environment, Owner, CostCenter
- **Estimated effort:** 0.25h

**Remediation:** Add the missing tags (Environment, Owner, CostCenter) to resource 'sg-acq001'. Use AWS Tag Editor for bulk tagging operations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | missing_required_tags |
| `missing_tags` | ['Environment', 'Owner', 'CostCenter'] |
| `resource_type` | AWS::EC2::SecurityGroup |
</details>

#### `MEDIUM` Resource 'acme-shared-with-partner-east-1' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter.

- **Gap ID:** `81debeac02609561`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:s3:::acme-shared-with-partner-east-1`
- **Current state:** Resource 'acme-shared-with-partner-east-1' has tags: (none). Missing: ['Environment', 'Owner', 'CostCenter'].
- **Required state:** All resources have required tags: Environment, Owner, CostCenter
- **Estimated effort:** 0.25h

**Remediation:** Add the missing tags (Environment, Owner, CostCenter) to resource 'acme-shared-with-partner-east-1'. Use AWS Tag Editor for bulk tagging operations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | missing_required_tags |
| `missing_tags` | ['Environment', 'Owner', 'CostCenter'] |
| `resource_type` | AWS::S3::Bucket |
</details>

#### `MEDIUM` Resource 'acme-data-archive-west-2' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter.

- **Gap ID:** `84901e250cb34de6`
- **Severity:** `MEDIUM`
- **Resource:** `arn:aws:s3:::acme-data-archive-west-2`
- **Current state:** Resource 'acme-data-archive-west-2' has tags: (none). Missing: ['Environment', 'Owner', 'CostCenter'].
- **Required state:** All resources have required tags: Environment, Owner, CostCenter
- **Estimated effort:** 0.25h

**Remediation:** Add the missing tags (Environment, Owner, CostCenter) to resource 'acme-data-archive-west-2'. Use AWS Tag Editor for bulk tagging operations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | missing_required_tags |
| `missing_tags` | ['Environment', 'Owner', 'CostCenter'] |
| `resource_type` | AWS::S3::Bucket |
</details>

#### `MEDIUM` Resource 'eipalloc-acq001' (AWS::EC2::EIP) is missing required tags: Environment, Owner, CostCenter.

- **Gap ID:** `c275d1916410beab`
- **Severity:** `MEDIUM`
- **Resource:** `eipalloc-acq001`
- **Current state:** Resource 'eipalloc-acq001' has tags: (none). Missing: ['Environment', 'Owner', 'CostCenter'].
- **Required state:** All resources have required tags: Environment, Owner, CostCenter
- **Estimated effort:** 0.25h

**Remediation:** Add the missing tags (Environment, Owner, CostCenter) to resource 'eipalloc-acq001'. Use AWS Tag Editor for bulk tagging operations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | missing_required_tags |
| `missing_tags` | ['Environment', 'Owner', 'CostCenter'] |
| `resource_type` | AWS::EC2::EIP |
</details>

#### `MEDIUM` Resource 'eipalloc-acq002' (AWS::EC2::EIP) is missing required tags: Environment, Owner, CostCenter.

- **Gap ID:** `f2c21ff5940ee8ea`
- **Severity:** `MEDIUM`
- **Resource:** `eipalloc-acq002`
- **Current state:** Resource 'eipalloc-acq002' has tags: (none). Missing: ['Environment', 'Owner', 'CostCenter'].
- **Required state:** All resources have required tags: Environment, Owner, CostCenter
- **Estimated effort:** 0.25h

**Remediation:** Add the missing tags (Environment, Owner, CostCenter) to resource 'eipalloc-acq002'. Use AWS Tag Editor for bulk tagging operations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `check_type` | missing_required_tags |
| `missing_tags` | ['Environment', 'Owner', 'CostCenter'] |
| `resource_type` | AWS::EC2::EIP |
</details>

### Data Protection

4 gap(s) detected.

#### `CRITICAL` S3 bucket 'acme-shared-with-partner-east-1' has public access enabled or Block Public Access is not fully configured.

- **Gap ID:** `0ce942192735caed`
- **Severity:** `CRITICAL`
- **Resource:** `arn:aws:s3:::acme-shared-with-partner-east-1`
- **Current state:** Bucket 'acme-shared-with-partner-east-1' does not have Block Public Access fully enabled.
- **Required state:** S3 Block Public Access enabled on all buckets
- **Estimated effort:** 0.5h

**Remediation:** Enable S3 Block Public Access on bucket 'acme-shared-with-partner-east-1'. Set all four Block Public Access settings to True: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `bucket_name` | acme-shared-with-partner-east-1 |
| `check_type` | s3_public_access |
</details>

#### `CRITICAL` S3 bucket 'acme-app-logs-east-1' has public access enabled or Block Public Access is not fully configured.

- **Gap ID:** `1cd8f48dc6d8d426`
- **Severity:** `CRITICAL`
- **Resource:** `arn:aws:s3:::acme-app-logs-east-1`
- **Current state:** Bucket 'acme-app-logs-east-1' does not have Block Public Access fully enabled.
- **Required state:** S3 Block Public Access enabled on all buckets
- **Estimated effort:** 0.5h

**Remediation:** Enable S3 Block Public Access on bucket 'acme-app-logs-east-1'. Set all four Block Public Access settings to True: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `bucket_name` | acme-app-logs-east-1 |
| `check_type` | s3_public_access |
</details>

#### `CRITICAL` S3 bucket 'acme-backups-west-2' has public access enabled or Block Public Access is not fully configured.

- **Gap ID:** `4195a3f1e132f62e`
- **Severity:** `CRITICAL`
- **Resource:** `arn:aws:s3:::acme-backups-west-2`
- **Current state:** Bucket 'acme-backups-west-2' does not have Block Public Access fully enabled.
- **Required state:** S3 Block Public Access enabled on all buckets
- **Estimated effort:** 0.5h

**Remediation:** Enable S3 Block Public Access on bucket 'acme-backups-west-2'. Set all four Block Public Access settings to True: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `bucket_name` | acme-backups-west-2 |
| `check_type` | s3_public_access |
</details>

#### `CRITICAL` S3 bucket 'acme-data-archive-west-2' has public access enabled or Block Public Access is not fully configured.

- **Gap ID:** `c0e4366dcccefb8e`
- **Severity:** `CRITICAL`
- **Resource:** `arn:aws:s3:::acme-data-archive-west-2`
- **Current state:** Bucket 'acme-data-archive-west-2' does not have Block Public Access fully enabled.
- **Required state:** S3 Block Public Access enabled on all buckets
- **Estimated effort:** 0.5h

**Remediation:** Enable S3 Block Public Access on bucket 'acme-data-archive-west-2'. Set all four Block Public Access settings to True: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `bucket_name` | acme-data-archive-west-2 |
| `check_type` | s3_public_access |
</details>

### Incident Response

2 gap(s) detected.

#### `HIGH` Amazon GuardDuty is not enabled in the acquired account.

- **Gap ID:** `6072223357c5a214`
- **Severity:** `HIGH`
- **Resource:** `123456789012`
- **Current state:** No GuardDuty detector found in the account.
- **Required state:** GuardDuty enabled in all active regions
- **Estimated effort:** 1.0h

**Remediation:** Enable Amazon GuardDuty to provide continuous threat detection and monitoring for malicious activity and unauthorized behavior.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `account_id` | 123456789012 |
| `check_type` | guardduty_enabled |
</details>

#### `HIGH` AWS Security Hub is not active in the acquired account.

- **Gap ID:** `8a5b07e6f794f2e6`
- **Severity:** `HIGH`
- **Resource:** `123456789012`
- **Current state:** No Security Hub instance found in the account.
- **Required state:** Security Hub enabled with standards active
- **Estimated effort:** 1.0h

**Remediation:** Enable AWS Security Hub to centralize and prioritize security findings from multiple AWS services and partner tools.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `account_id` | 123456789012 |
| `check_type` | security_hub_enabled |
</details>

### Compliance

2 gap(s) detected.

#### `HIGH` AWS Config is not recording resource configuration changes in the acquired account.

- **Gap ID:** `1350480c0327a797`
- **Severity:** `HIGH`
- **Resource:** `123456789012`
- **Current state:** No AWS Config configuration recorder found in the account.
- **Required state:** AWS Config recorder enabled and recording all resource types
- **Estimated effort:** 2.0h

**Remediation:** Enable AWS Config with a configuration recorder to track resource configuration changes and evaluate compliance rules.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `account_id` | 123456789012 |
| `check_type` | config_recording |
</details>

#### `MEDIUM` AWS Trusted Advisor checks are not accessible in the acquired account.

- **Gap ID:** `f732fe14569ca9e3`
- **Severity:** `MEDIUM`
- **Resource:** `123456789012`
- **Current state:** No Trusted Advisor check resources found in the account.
- **Required state:** Trusted Advisor accessible with Business or Enterprise support
- **Estimated effort:** 0.5h

**Remediation:** Ensure the account has Business or Enterprise support plan to access Trusted Advisor checks for cost optimization and security recommendations.

<details><summary>Details</summary>

| Key | Value |
|---|---|
| `account_id` | 123456789012 |
| `check_type` | trusted_advisor |
</details>

## Findings by Severity

### `CRITICAL` — 7 gap(s)

- **[DataProtection]** S3 bucket 'acme-shared-with-partner-east-1' has public access enabled or Block Public Access is not fully configured. — Resource: `arn:aws:s3:::acme-shared-with-partner-east-1` (0.5h)
- **[DataProtection]** S3 bucket 'acme-app-logs-east-1' has public access enabled or Block Public Access is not fully configured. — Resource: `arn:aws:s3:::acme-app-logs-east-1` (0.5h)
- **[IAM]** IAM role 'AcmeAnalyticsRole' has policies with wildcard actions ('Action': '*'). — Resource: `arn:aws:iam::123456789012:role/AcmeAnalyticsRole` (2.0h)
- **[Network]** Security group 'sg-acq001' allows unrestricted ingress (0.0.0.0/0) on sensitive port(s) 22. — Resource: `sg-acq001` (1.0h)
- **[DataProtection]** S3 bucket 'acme-backups-west-2' has public access enabled or Block Public Access is not fully configured. — Resource: `arn:aws:s3:::acme-backups-west-2` (0.5h)
- **[Logging]** No CloudTrail trail detected in the account. Audit logging is not configured. — Resource: `123456789012` (1.0h)
- **[DataProtection]** S3 bucket 'acme-data-archive-west-2' has public access enabled or Block Public Access is not fully configured. — Resource: `arn:aws:s3:::acme-data-archive-west-2` (0.5h)

### `HIGH` — 9 gap(s)

- **[Compliance]** AWS Config is not recording resource configuration changes in the acquired account. — Resource: `123456789012` (2.0h)
- **[Logging]** VPC 'vpc-acq-west2' does not have VPC Flow Logs enabled. — Resource: `vpc-acq-west2` (0.5h)
- **[IncidentResponse]** Amazon GuardDuty is not enabled in the acquired account. — Resource: `123456789012` (1.0h)
- **[IAM]** IAM role 'AcmeAnalyticsRole' does not enforce MFA in its trust policy. — Resource: `arn:aws:iam::123456789012:role/AcmeAnalyticsRole` (0.5h)
- **[IncidentResponse]** AWS Security Hub is not active in the acquired account. — Resource: `123456789012` (1.0h)
- **[Logging]** VPC 'vpc-acq-east1' does not have VPC Flow Logs enabled. — Resource: `vpc-acq-east1` (0.5h)
- **[IAM]** IAM role 'AcmeAppRole' does not enforce MFA in its trust policy. — Resource: `arn:aws:iam::123456789012:role/AcmeAppRole` (0.5h)
- **[Network]** Security group 'sg-acq003' allows unrestricted ingress (0.0.0.0/0) on port(s) 8080. — Resource: `sg-acq003` (1.0h)
- **[IAM]** IAM role 'AcmePartnerAuditRole' does not enforce MFA in its trust policy. — Resource: `arn:aws:iam::123456789012:role/AcmePartnerAuditRole` (0.5h)

### `MEDIUM` — 20 gap(s)

- **[Tagging]** Resource 'AcmeOrderProcessor' (AWS::Lambda::Function) is missing required tags: Environment, Owner, CostCenter. — Resource: `arn:aws:lambda:us-east-1:123456789012:function:AcmeOrderProcessor` (0.25h)
- **[Encryption]** S3 bucket 'acme-app-logs-east-1' does not have default encryption enabled. — Resource: `arn:aws:s3:::acme-app-logs-east-1` (0.5h)
- **[Tagging]** Resource 'acme-backups-west-2' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter. — Resource: `arn:aws:s3:::acme-backups-west-2` (0.25h)
- **[Encryption]** S3 bucket 'acme-shared-with-partner-east-1' does not have default encryption enabled. — Resource: `arn:aws:s3:::acme-shared-with-partner-east-1` (0.5h)
- **[Tagging]** Resource 'acme-app-logs-east-1' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter. — Resource: `arn:aws:s3:::acme-app-logs-east-1` (0.25h)
- **[Tagging]** Resource 'sg-acq003' (AWS::EC2::SecurityGroup) is missing required tags: Environment, Owner, CostCenter. — Resource: `sg-acq003` (0.25h)
- **[IAM]** IAM role 'AcmeEc2Role' has stale credentials (never used since last use). — Resource: `arn:aws:iam::123456789012:role/AcmeEc2Role` (1.0h)
- **[Tagging]** Resource 'sg-acq002' (AWS::EC2::SecurityGroup) is missing required tags: Environment, Owner, CostCenter. — Resource: `sg-acq002` (0.25h)
- **[Tagging]** Resource 'sg-acq001' (AWS::EC2::SecurityGroup) is missing required tags: Environment, Owner, CostCenter. — Resource: `sg-acq001` (0.25h)
- **[Encryption]** S3 bucket 'acme-data-archive-west-2' does not have default encryption enabled. — Resource: `arn:aws:s3:::acme-data-archive-west-2` (0.5h)
- **[Tagging]** Resource 'acme-shared-with-partner-east-1' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter. — Resource: `arn:aws:s3:::acme-shared-with-partner-east-1` (0.25h)
- **[Tagging]** Resource 'acme-data-archive-west-2' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter. — Resource: `arn:aws:s3:::acme-data-archive-west-2` (0.25h)
- **[Tagging]** Resource 'eipalloc-acq001' (AWS::EC2::EIP) is missing required tags: Environment, Owner, CostCenter. — Resource: `eipalloc-acq001` (0.25h)
- **[IAM]** IAM role 'AcmeLambdaRole' has stale credentials (never used since last use). — Resource: `arn:aws:iam::123456789012:role/AcmeLambdaRole` (1.0h)
- **[IAM]** IAM role 'AcmePartnerAuditRole' has stale credentials (never used since last use). — Resource: `arn:aws:iam::123456789012:role/AcmePartnerAuditRole` (1.0h)
- **[IAM]** IAM role 'AcmeAppRole' has stale credentials (never used since last use). — Resource: `arn:aws:iam::123456789012:role/AcmeAppRole` (1.0h)
- **[Encryption]** S3 bucket 'acme-backups-west-2' does not have default encryption enabled. — Resource: `arn:aws:s3:::acme-backups-west-2` (0.5h)
- **[Tagging]** Resource 'eipalloc-acq002' (AWS::EC2::EIP) is missing required tags: Environment, Owner, CostCenter. — Resource: `eipalloc-acq002` (0.25h)
- **[Compliance]** AWS Trusted Advisor checks are not accessible in the acquired account. — Resource: `123456789012` (0.5h)
- **[IAM]** IAM role 'AcmeAnalyticsRole' has stale credentials (never used since last use). — Resource: `arn:aws:iam::123456789012:role/AcmeAnalyticsRole` (1.0h)

## Remediation Priority List

Ordered by severity (CRITICAL first), then estimated effort (ascending).

| # | Severity | Dimension | Finding | Resource | Effort (h) | Remediation |
|---|---|---|---|---|---|---|
| 1 | `CRITICAL` | Data Protection | S3 bucket 'acme-shared-with-partner-east-1' has public access enabled or Block Public Access is not fully configured. | `arn:aws:s3:::acme-shared-with-partner-east-1` | 0.5 | Enable S3 Block Public Access on bucket 'acme-shared-with-partner-east-1'. Set all four Block Public Access settings to True: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets. |
| 2 | `CRITICAL` | Data Protection | S3 bucket 'acme-app-logs-east-1' has public access enabled or Block Public Access is not fully configured. | `arn:aws:s3:::acme-app-logs-east-1` | 0.5 | Enable S3 Block Public Access on bucket 'acme-app-logs-east-1'. Set all four Block Public Access settings to True: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets. |
| 3 | `CRITICAL` | Data Protection | S3 bucket 'acme-backups-west-2' has public access enabled or Block Public Access is not fully configured. | `arn:aws:s3:::acme-backups-west-2` | 0.5 | Enable S3 Block Public Access on bucket 'acme-backups-west-2'. Set all four Block Public Access settings to True: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets. |
| 4 | `CRITICAL` | Data Protection | S3 bucket 'acme-data-archive-west-2' has public access enabled or Block Public Access is not fully configured. | `arn:aws:s3:::acme-data-archive-west-2` | 0.5 | Enable S3 Block Public Access on bucket 'acme-data-archive-west-2'. Set all four Block Public Access settings to True: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets. |
| 5 | `CRITICAL` | Logging | No CloudTrail trail detected in the account. Audit logging is not configured. | `123456789012` | 1.0 | Enable CloudTrail with a multi-region trail and configure log file validation. Store logs in an S3 bucket with appropriate lifecycle policies. |
| 6 | `CRITICAL` | Network | Security group 'sg-acq001' allows unrestricted ingress (0.0.0.0/0) on sensitive port(s) 22. | `sg-acq001` | 1.0 | Restrict the ingress rule to specific CIDR blocks or security groups that require access. For SSH (22), use a bastion host or AWS Systems Manager Session Manager instead. |
| 7 | `CRITICAL` | IAM | IAM role 'AcmeAnalyticsRole' has policies with wildcard actions ('Action': '*'). | `arn:aws:iam::123456789012:role/AcmeAnalyticsRole` | 2.0 | Replace wildcard action with explicit, least-privilege action list. Use IAM Access Analyzer to identify used actions. |
| 8 | `HIGH` | IAM | IAM role 'AcmeAnalyticsRole' does not enforce MFA in its trust policy. | `arn:aws:iam::123456789012:role/AcmeAnalyticsRole` | 0.5 | Add an MFA condition (aws:MultiFactorAuthPresent) to the role's trust policy. |
| 9 | `HIGH` | IAM | IAM role 'AcmeAppRole' does not enforce MFA in its trust policy. | `arn:aws:iam::123456789012:role/AcmeAppRole` | 0.5 | Add an MFA condition (aws:MultiFactorAuthPresent) to the role's trust policy. |
| 10 | `HIGH` | IAM | IAM role 'AcmePartnerAuditRole' does not enforce MFA in its trust policy. | `arn:aws:iam::123456789012:role/AcmePartnerAuditRole` | 0.5 | Add an MFA condition (aws:MultiFactorAuthPresent) to the role's trust policy. |
| 11 | `HIGH` | Logging | VPC 'vpc-acq-west2' does not have VPC Flow Logs enabled. | `vpc-acq-west2` | 0.5 | Enable VPC Flow Logs for this VPC. Configure delivery to CloudWatch Logs or S3 for network traffic analysis. |
| 12 | `HIGH` | Logging | VPC 'vpc-acq-east1' does not have VPC Flow Logs enabled. | `vpc-acq-east1` | 0.5 | Enable VPC Flow Logs for this VPC. Configure delivery to CloudWatch Logs or S3 for network traffic analysis. |
| 13 | `HIGH` | Incident Response | Amazon GuardDuty is not enabled in the acquired account. | `123456789012` | 1.0 | Enable Amazon GuardDuty to provide continuous threat detection and monitoring for malicious activity and unauthorized behavior. |
| 14 | `HIGH` | Incident Response | AWS Security Hub is not active in the acquired account. | `123456789012` | 1.0 | Enable AWS Security Hub to centralize and prioritize security findings from multiple AWS services and partner tools. |
| 15 | `HIGH` | Network | Security group 'sg-acq003' allows unrestricted ingress (0.0.0.0/0) on port(s) 8080. | `sg-acq003` | 1.0 | Restrict the ingress rule to specific CIDR blocks or security groups that require access. Use VPC endpoints for AWS service access where possible. |
| 16 | `HIGH` | Compliance | AWS Config is not recording resource configuration changes in the acquired account. | `123456789012` | 2.0 | Enable AWS Config with a configuration recorder to track resource configuration changes and evaluate compliance rules. |
| 17 | `MEDIUM` | Tagging | Resource 'AcmeOrderProcessor' (AWS::Lambda::Function) is missing required tags: Environment, Owner, CostCenter. | `arn:aws:lambda:us-east-1:123456789012:function:AcmeOrderProcessor` | 0.25 | Add the missing tags (Environment, Owner, CostCenter) to resource 'AcmeOrderProcessor'. Use AWS Tag Editor for bulk tagging operations. |
| 18 | `MEDIUM` | Tagging | Resource 'acme-backups-west-2' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter. | `arn:aws:s3:::acme-backups-west-2` | 0.25 | Add the missing tags (Environment, Owner, CostCenter) to resource 'acme-backups-west-2'. Use AWS Tag Editor for bulk tagging operations. |
| 19 | `MEDIUM` | Tagging | Resource 'acme-app-logs-east-1' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter. | `arn:aws:s3:::acme-app-logs-east-1` | 0.25 | Add the missing tags (Environment, Owner, CostCenter) to resource 'acme-app-logs-east-1'. Use AWS Tag Editor for bulk tagging operations. |
| 20 | `MEDIUM` | Tagging | Resource 'sg-acq003' (AWS::EC2::SecurityGroup) is missing required tags: Environment, Owner, CostCenter. | `sg-acq003` | 0.25 | Add the missing tags (Environment, Owner, CostCenter) to resource 'sg-acq003'. Use AWS Tag Editor for bulk tagging operations. |
| 21 | `MEDIUM` | Tagging | Resource 'sg-acq002' (AWS::EC2::SecurityGroup) is missing required tags: Environment, Owner, CostCenter. | `sg-acq002` | 0.25 | Add the missing tags (Environment, Owner, CostCenter) to resource 'sg-acq002'. Use AWS Tag Editor for bulk tagging operations. |
| 22 | `MEDIUM` | Tagging | Resource 'sg-acq001' (AWS::EC2::SecurityGroup) is missing required tags: Environment, Owner, CostCenter. | `sg-acq001` | 0.25 | Add the missing tags (Environment, Owner, CostCenter) to resource 'sg-acq001'. Use AWS Tag Editor for bulk tagging operations. |
| 23 | `MEDIUM` | Tagging | Resource 'acme-shared-with-partner-east-1' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter. | `arn:aws:s3:::acme-shared-with-partner-east-1` | 0.25 | Add the missing tags (Environment, Owner, CostCenter) to resource 'acme-shared-with-partner-east-1'. Use AWS Tag Editor for bulk tagging operations. |
| 24 | `MEDIUM` | Tagging | Resource 'acme-data-archive-west-2' (AWS::S3::Bucket) is missing required tags: Environment, Owner, CostCenter. | `arn:aws:s3:::acme-data-archive-west-2` | 0.25 | Add the missing tags (Environment, Owner, CostCenter) to resource 'acme-data-archive-west-2'. Use AWS Tag Editor for bulk tagging operations. |
| 25 | `MEDIUM` | Tagging | Resource 'eipalloc-acq001' (AWS::EC2::EIP) is missing required tags: Environment, Owner, CostCenter. | `eipalloc-acq001` | 0.25 | Add the missing tags (Environment, Owner, CostCenter) to resource 'eipalloc-acq001'. Use AWS Tag Editor for bulk tagging operations. |
| 26 | `MEDIUM` | Tagging | Resource 'eipalloc-acq002' (AWS::EC2::EIP) is missing required tags: Environment, Owner, CostCenter. | `eipalloc-acq002` | 0.25 | Add the missing tags (Environment, Owner, CostCenter) to resource 'eipalloc-acq002'. Use AWS Tag Editor for bulk tagging operations. |
| 27 | `MEDIUM` | Compliance | AWS Trusted Advisor checks are not accessible in the acquired account. | `123456789012` | 0.5 | Ensure the account has Business or Enterprise support plan to access Trusted Advisor checks for cost optimization and security recommendations. |
| 28 | `MEDIUM` | Encryption | S3 bucket 'acme-app-logs-east-1' does not have default encryption enabled. | `arn:aws:s3:::acme-app-logs-east-1` | 0.5 | Enable default encryption on the bucket using SSE-S3 (AES-256) or SSE-KMS. Use aws s3api put-bucket-encryption to apply. |
| 29 | `MEDIUM` | Encryption | S3 bucket 'acme-shared-with-partner-east-1' does not have default encryption enabled. | `arn:aws:s3:::acme-shared-with-partner-east-1` | 0.5 | Enable default encryption on the bucket using SSE-S3 (AES-256) or SSE-KMS. Use aws s3api put-bucket-encryption to apply. |
| 30 | `MEDIUM` | Encryption | S3 bucket 'acme-data-archive-west-2' does not have default encryption enabled. | `arn:aws:s3:::acme-data-archive-west-2` | 0.5 | Enable default encryption on the bucket using SSE-S3 (AES-256) or SSE-KMS. Use aws s3api put-bucket-encryption to apply. |
| 31 | `MEDIUM` | Encryption | S3 bucket 'acme-backups-west-2' does not have default encryption enabled. | `arn:aws:s3:::acme-backups-west-2` | 0.5 | Enable default encryption on the bucket using SSE-S3 (AES-256) or SSE-KMS. Use aws s3api put-bucket-encryption to apply. |
| 32 | `MEDIUM` | IAM | IAM role 'AcmeEc2Role' has stale credentials (never used since last use). | `arn:aws:iam::123456789012:role/AcmeEc2Role` | 1.0 | Review whether this role is still needed. If not, delete it. If so, rotate its credentials and document the use case. |
| 33 | `MEDIUM` | IAM | IAM role 'AcmeLambdaRole' has stale credentials (never used since last use). | `arn:aws:iam::123456789012:role/AcmeLambdaRole` | 1.0 | Review whether this role is still needed. If not, delete it. If so, rotate its credentials and document the use case. |
| 34 | `MEDIUM` | IAM | IAM role 'AcmePartnerAuditRole' has stale credentials (never used since last use). | `arn:aws:iam::123456789012:role/AcmePartnerAuditRole` | 1.0 | Review whether this role is still needed. If not, delete it. If so, rotate its credentials and document the use case. |
| 35 | `MEDIUM` | IAM | IAM role 'AcmeAppRole' has stale credentials (never used since last use). | `arn:aws:iam::123456789012:role/AcmeAppRole` | 1.0 | Review whether this role is still needed. If not, delete it. If so, rotate its credentials and document the use case. |
| 36 | `MEDIUM` | IAM | IAM role 'AcmeAnalyticsRole' has stale credentials (never used since last use). | `arn:aws:iam::123456789012:role/AcmeAnalyticsRole` | 1.0 | Review whether this role is still needed. If not, delete it. If so, rotate its credentials and document the use case. |

