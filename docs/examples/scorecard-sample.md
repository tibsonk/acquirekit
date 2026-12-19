# Security Posture Scorecard

**Account:** `123456789012`
**Assessment Date:** 2025-01-15T14:30:00Z
**Schema Version:** 1.0

---

## Executive Summary

| Metric | Value |
|--------|-------|
| **Total Gaps** | 11 |
| **CRITICAL** | 2 |
| **HIGH** | 3 |
| **MEDIUM** | 3 |
| **LOW** | 2 |
| **INFO** | 1 |
| **Risk Rating** | HIGH |

This account presents **2 critical security gaps** that require immediate remediation before integration. The overly permissive IAM role and unrestricted SSH access represent the highest-priority items. Encryption gaps across EBS, RDS, and S3 add further risk for data-at-rest compliance. Overall, 11 findings span 7 of 8 assessed dimensions.

**Estimated Total Remediation Effort:** 34.5 hours

---

## Findings by Dimension

### IAM (2 findings)

| ID | Severity | Finding | Resource |
|----|----------|---------|----------|
| iam-wildcard-actions-admin-role | CRITICAL | IAM role has Action:* allowing unrestricted API access across all AWS services | `arn:aws:iam::123456789012:role/AcquiredAdminRole` |
| iam-stale-credentials | INFO | IAM user has access keys unused for over 90 days | `arn:aws:iam::123456789012:user/svc-legacy-integration` |

### Network (1 finding)

| ID | Severity | Finding | Resource |
|----|----------|---------|----------|
| network-ssh-open-to-world | CRITICAL | Security group allows SSH (port 22) ingress from 0.0.0.0/0 | `arn:aws:ec2:us-east-1:123456789012:security-group/sg-0a1b2c3d4e5f67890` |

### Encryption (3 findings)

| ID | Severity | Finding | Resource |
|----|----------|---------|----------|
| encryption-ebs-unencrypted-vol | HIGH | EBS volume attached to production instance is not encrypted | `arn:aws:ec2:us-east-1:123456789012:volume/vol-0123456789abcdef0` |
| encryption-rds-unencrypted | HIGH | RDS instance storing tenant data is not encrypted at rest | `arn:aws:rds:us-east-1:123456789012:db:proptech-tenant-db` |
| encryption-s3-no-default-encryption | MEDIUM | S3 bucket used for document storage lacks default encryption configuration | `arn:aws:s3:::proptech-tenant-documents` |

### Logging (2 findings)

| ID | Severity | Finding | Resource |
|----|----------|---------|----------|
| logging-no-vpc-flow-logs | MEDIUM | VPC Flow Logs are not enabled on the production VPC | `arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0abc123def456789` |
| logging-no-cloudtrail-data-events | MEDIUM | CloudTrail data events are not enabled for S3 and Lambda | `arn:aws:cloudtrail:us-east-1:123456789012:trail/proptech-mgmt-trail` |

### Incident Response (1 finding)

| ID | Severity | Finding | Resource |
|----|----------|---------|----------|
| incident-response-no-guardduty | HIGH | Amazon GuardDuty is not enabled in the account | `arn:aws:guardduty:us-east-1:123456789012:detector/not-configured` |

### Tagging (1 finding)

| ID | Severity | Finding | Resource |
|----|----------|---------|----------|
| tagging-missing-required-tags | LOW | Multiple resources are missing required tags (Environment, Owner, CostCenter) | `arn:aws:ec2:us-east-1:123456789012:instance/multiple-resources` |

### Compliance (1 finding)

| ID | Severity | Finding | Resource |
|----|----------|---------|----------|
| compliance-no-config-recorder | LOW | AWS Config recorder is not enabled in the account | `arn:aws:config:us-east-1:123456789012:recorder/not-configured` |

### Data Protection (0 findings)

No findings in this dimension.

---

## Findings by Severity

### CRITICAL (2)

1. **iam-wildcard-actions-admin-role** — IAM role has Action:* allowing unrestricted API access across all AWS services
   - **Dimension:** IAM
   - **Resource:** `arn:aws:iam::123456789012:role/AcquiredAdminRole`
   - **Current State:** Role 'AcquiredAdminRole' has policy statement with Effect:Allow, Action:*, Resource:*
   - **Required State:** IAM roles must follow least-privilege with explicitly scoped actions per service
   - **Remediation:** Replace wildcard Action:* with specific service actions required by the workload. Use IAM Access Analyzer to identify actually-used permissions and create a scoped policy.
   - **Effort:** 8.0 hours

2. **network-ssh-open-to-world** — Security group allows SSH (port 22) ingress from 0.0.0.0/0
   - **Dimension:** Network
   - **Resource:** `arn:aws:ec2:us-east-1:123456789012:security-group/sg-0a1b2c3d4e5f67890`
   - **Current State:** Security group 'sg-0a1b2c3d4e5f67890' allows inbound TCP/22 from 0.0.0.0/0
   - **Required State:** SSH access must be restricted to known CIDR ranges or accessed via SSM Session Manager
   - **Remediation:** Remove the 0.0.0.0/0 ingress rule on port 22. Implement AWS Systems Manager Session Manager for shell access, or restrict SSH to the corporate VPN CIDR range.
   - **Effort:** 2.0 hours

### HIGH (3)

3. **encryption-ebs-unencrypted-vol** — EBS volume attached to production instance is not encrypted
   - **Dimension:** Encryption
   - **Resource:** `arn:aws:ec2:us-east-1:123456789012:volume/vol-0123456789abcdef0`
   - **Current State:** EBS volume 'vol-0123456789abcdef0' is unencrypted and attached to instance i-0a1b2c3d4e5f6789
   - **Required State:** All EBS volumes must be encrypted at rest using AWS KMS (account-level default encryption enabled)
   - **Remediation:** Create an encrypted snapshot of the volume, then create a new encrypted volume from the snapshot. Replace the unencrypted volume attachment. Enable account-level EBS encryption default.
   - **Effort:** 4.0 hours

4. **incident-response-no-guardduty** — Amazon GuardDuty is not enabled in the account
   - **Dimension:** Incident Response
   - **Resource:** `arn:aws:guardduty:us-east-1:123456789012:detector/not-configured`
   - **Current State:** GuardDuty detector is not configured in us-east-1 or any other region
   - **Required State:** GuardDuty must be enabled in all active regions with S3 protection and EKS audit log monitoring
   - **Remediation:** Enable GuardDuty in all active regions via the Organizations delegated administrator. Enable S3 Protection and EKS Audit Log Monitoring features. Configure findings export to a central Security Hub.
   - **Effort:** 3.0 hours

5. **encryption-rds-unencrypted** — RDS instance storing tenant data is not encrypted at rest
   - **Dimension:** Encryption
   - **Resource:** `arn:aws:rds:us-east-1:123456789012:db:proptech-tenant-db`
   - **Current State:** RDS instance 'proptech-tenant-db' has StorageEncrypted=false
   - **Required State:** All RDS instances must be encrypted at rest using AWS KMS with a customer-managed key
   - **Remediation:** Create an encrypted snapshot of the RDS instance, then restore a new encrypted instance from the snapshot. Update application connection strings to the new endpoint. Delete the unencrypted instance after validation.
   - **Effort:** 6.0 hours

### MEDIUM (3)

6. **logging-no-vpc-flow-logs** — VPC Flow Logs are not enabled on the production VPC
   - **Dimension:** Logging
   - **Resource:** `arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0abc123def456789`
   - **Current State:** VPC 'vpc-0abc123def456789' (production) has no flow log configuration
   - **Required State:** All VPCs must have flow logs enabled with REJECT traffic captured and sent to CloudWatch Logs or S3
   - **Remediation:** Create a VPC Flow Log on vpc-0abc123def456789 capturing REJECT traffic. Configure delivery to a CloudWatch Logs group with 90-day retention or to an S3 bucket with lifecycle policy.
   - **Effort:** 1.5 hours

7. **encryption-s3-no-default-encryption** — S3 bucket used for document storage lacks default encryption configuration
   - **Dimension:** Encryption
   - **Resource:** `arn:aws:s3:::proptech-tenant-documents`
   - **Current State:** Bucket 'proptech-tenant-documents' has no default encryption (SSE) configured
   - **Required State:** All S3 buckets must have default encryption enabled with SSE-S3 at minimum, SSE-KMS preferred for sensitive data
   - **Remediation:** Enable default encryption on the bucket using SSE-KMS with a customer-managed key. Existing unencrypted objects will remain unencrypted — run a copy-in-place operation to encrypt them.
   - **Effort:** 1.0 hours

8. **logging-no-cloudtrail-data-events** — CloudTrail data events are not enabled for S3 and Lambda
   - **Dimension:** Logging
   - **Resource:** `arn:aws:cloudtrail:us-east-1:123456789012:trail/proptech-mgmt-trail`
   - **Current State:** CloudTrail trail exists but only captures management events; no data event selectors configured
   - **Required State:** CloudTrail must capture data events for S3 object-level operations and Lambda invocations in addition to management events
   - **Remediation:** Add data event selectors to the existing CloudTrail trail for S3 object-level activity and Lambda function invocations. Consider using CloudTrail Lake for advanced querying.
   - **Effort:** 2.0 hours

### LOW (2)

9. **tagging-missing-required-tags** — Multiple resources are missing required tags (Environment, Owner, CostCenter)
   - **Dimension:** Tagging
   - **Resource:** `arn:aws:ec2:us-east-1:123456789012:instance/multiple-resources`
   - **Current State:** 47 of 132 taggable resources are missing one or more required tags from the baseline tag policy
   - **Required State:** All resources must have the following tags: Environment, Owner, CostCenter, Project, and DataClassification
   - **Remediation:** Deploy an AWS Tag Editor bulk tagging operation to add missing required tags. Implement an SCP or tag policy via Organizations to enforce tagging on resource creation.
   - **Effort:** 4.0 hours

10. **compliance-no-config-recorder** — AWS Config recorder is not enabled in the account
    - **Dimension:** Compliance
    - **Resource:** `arn:aws:config:us-east-1:123456789012:recorder/not-configured`
    - **Current State:** No AWS Config recorder or delivery channel is configured in us-east-1
    - **Required State:** AWS Config must be enabled with a recorder capturing all resource types and delivering to a central S3 bucket
    - **Remediation:** Enable AWS Config with a recorder that captures all supported resource types. Configure a delivery channel to an S3 bucket. Deploy conformance packs aligned to the parent organization's compliance framework.
    - **Effort:** 2.0 hours

### INFO (1)

11. **iam-stale-credentials** — IAM user has access keys unused for over 90 days
    - **Dimension:** IAM
    - **Resource:** `arn:aws:iam::123456789012:user/svc-legacy-integration`
    - **Current State:** IAM user 'svc-legacy-integration' has access key AKIA*** last used 127 days ago
    - **Required State:** All IAM access keys must be rotated every 90 days; unused keys older than 90 days must be deactivated
    - **Remediation:** Deactivate the unused access key for 'svc-legacy-integration'. Investigate whether the integration is still needed. If active, rotate the key and update the consuming application. Consider migrating to IAM roles.
    - **Effort:** 1.0 hours

---

## Remediation Priority List

Sorted by severity (CRITICAL first), then by estimated effort (lowest first) within each severity level.

| Priority | Gap ID | Severity | Dimension | Effort (hrs) | Remediation Summary |
|----------|--------|----------|-----------|:------------:|---------------------|
| 1 | network-ssh-open-to-world | CRITICAL | Network | 2.0 | Restrict SSH to VPN CIDR or use SSM Session Manager |
| 2 | iam-wildcard-actions-admin-role | CRITICAL | IAM | 8.0 | Scope IAM policy to least-privilege using Access Analyzer |
| 3 | incident-response-no-guardduty | HIGH | Incident Response | 3.0 | Enable GuardDuty in all active regions |
| 4 | encryption-ebs-unencrypted-vol | HIGH | Encryption | 4.0 | Create encrypted snapshot and replace volume |
| 5 | encryption-rds-unencrypted | HIGH | Encryption | 6.0 | Restore encrypted RDS from snapshot |
| 6 | encryption-s3-no-default-encryption | MEDIUM | Encryption | 1.0 | Enable SSE-KMS default encryption on bucket |
| 7 | logging-no-vpc-flow-logs | MEDIUM | Logging | 1.5 | Enable VPC Flow Logs for REJECT traffic |
| 8 | logging-no-cloudtrail-data-events | MEDIUM | Logging | 2.0 | Add S3 and Lambda data event selectors to trail |
| 9 | compliance-no-config-recorder | LOW | Compliance | 2.0 | Enable Config recorder with conformance packs |
| 10 | tagging-missing-required-tags | LOW | Tagging | 4.0 | Bulk-tag resources and enforce via tag policy |
| 11 | iam-stale-credentials | INFO | IAM | 1.0 | Deactivate unused key, migrate to IAM roles |

---

*Generated by AcquireKit Module 2 — Security Posture Assessment*
*Baseline: acquirekit/baselines/security_baseline.json*
*Inventory: outputs/inventory-123456789012.json*
