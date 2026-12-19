# Conflict Report

**Acquired Account:** 123456789012  
**Parent Account:** 987654321098  
**Analysis Timestamp:** 2024-11-15T14:32:08Z  
**Schema Version:** 1.0

---

## Executive Summary

| Conflict Type | Count |
|---------------|-------|
| CIDR Overlaps | 2 |
| Naming Collisions | 3 |
| IAM Contradictions | 2 |
| Security Group Overlaps | 1 |
| Resource Quota Conflicts | 1 |
| **Total** | **9** |

| Severity | Count |
|----------|-------|
| CRITICAL | 4 |
| HIGH | 3 |
| MEDIUM | 2 |
| LOW | 0 |
| INFO | 0 |

---

## CIDR Overlaps

### CRITICAL: VPC CIDR 10.0.0.0/16 fully overlaps parent VPC

**Description:** The acquired account VPC (vpc-0abc1234def56789a) uses CIDR 10.0.0.0/16 which completely overlaps the parent account VPC (vpc-0fed9876cba54321b) also using 10.0.0.0/16. Direct VPC peering or Transit Gateway attachment is impossible without re-addressing one side.

**Affected Resources:**
- Acquired: `vpc-0abc1234def56789a` (10.0.0.0/16, us-east-1)
- Parent: `vpc-0fed9876cba54321b` (10.0.0.0/16)

**Recommended Resolution:** Re-address the acquired VPC to a non-overlapping range (e.g., 10.128.0.0/16) before establishing connectivity. Use a phased migration with temporary NAT for cross-VPC traffic during transition.

---

### HIGH: Subnet 10.0.1.0/24 overlaps parent subnet in production VPC

**Description:** The acquired account subnet (subnet-0aaa1111bbbb2222c) in availability zone us-east-1a uses CIDR 10.0.1.0/24 which overlaps a parent account subnet (subnet-0ddd4444eeee5555f) using the same range. Both subnets host production workloads.

**Affected Resources:**
- Acquired: `subnet-0aaa1111bbbb2222c` (10.0.1.0/24, us-east-1a)
- Parent: `subnet-0ddd4444eeee5555f` (10.0.1.0/24)

**Recommended Resolution:** Migrate acquired workloads to a new subnet with a non-overlapping CIDR (e.g., 10.128.1.0/24). Update route tables and security groups to reference the new subnet after migration.

---

## Naming Collisions

### CRITICAL: S3 bucket 'acme-app-logs' exists in both accounts

**Description:** The S3 bucket 'acme-app-logs' exists in the acquired account and is also referenced in the parent account IAM policies and application configurations. S3 bucket names are globally unique, so consolidation requires renaming one bucket and updating all references.

**Affected Resources:**
- Acquired: `arn:aws:s3:::acme-app-logs` (us-east-1, ~2.45M objects)
- Parent: `arn:aws:s3:::acme-app-logs-parent` (us-east-1)

**Recommended Resolution:** Rename the acquired bucket to 'acme-app-logs-acquired' or adopt a unified naming convention (e.g., '{business-unit}-{env}-app-logs'). Update all application configs, IAM policies, and Lambda environment variables referencing the old name.

---

### HIGH: IAM role 'AdminRole' exists in both accounts

**Description:** Both accounts have an IAM role named 'AdminRole' with different trust policies and permission boundaries. When consolidating under AWS Organizations, role name collisions can cause confusion in cross-account access patterns and audit trails.

**Affected Resources:**
- Acquired: `arn:aws:iam::123456789012:role/AdminRole` (policies: AdministratorAccess)
- Parent: `arn:aws:iam::987654321098:role/AdminRole` (policies: AdministratorAccess, SecurityAudit)

**Recommended Resolution:** Rename the acquired account role to 'AdminRole-acquired' or adopt a naming convention that includes the business unit (e.g., 'PropTech-AdminRole'). Update all trust policies and SAML/SSO mappings that reference the role by name.

---

### MEDIUM: Lambda function 'data-processor' exists in same region

**Description:** Both accounts have a Lambda function named 'data-processor' deployed in us-east-1. While Lambda names are account-scoped, consolidation into a single account would cause a naming conflict. Both functions serve different business logic.

**Affected Resources:**
- Acquired: `arn:aws:lambda:us-east-1:123456789012:function:data-processor` (python3.11)
- Parent: `arn:aws:lambda:us-east-1:987654321098:function:data-processor` (python3.11)

**Recommended Resolution:** Adopt a prefixed naming convention during migration (e.g., 'proptech-data-processor' vs 'core-data-processor'). Update all EventBridge rules, API Gateway integrations, and Step Functions that invoke the function by name.

---

## IAM Contradictions

### CRITICAL: Wildcard principal in acquired role trust policy

**Description:** The acquired account role 'CrossAccountDataRole' (arn:aws:iam::123456789012:role/CrossAccountDataRole) has a trust policy with Principal set to '*' (wildcard). This allows any AWS account to assume the role, creating an uncontrolled access path that contradicts the parent's zero-trust IAM posture.

**Affected Resources:**
- Acquired: `arn:aws:iam::123456789012:role/CrossAccountDataRole`
- Trust Principal: `*` (no conditions)
- Parent Requirement: Explicit principal with ExternalId

**Recommended Resolution:** Replace the wildcard principal with the specific account IDs or ARNs that require access. Add an aws:PrincipalOrgID condition to restrict assumptions to the organization. Enable IAM Access Analyzer to monitor external access.

---

### HIGH: External account 999988887777 trusted in role policy

**Description:** The acquired account role 'VendorIntegrationRole' trusts external account 999988887777 which is not part of the parent organization. This trust relationship was not documented in the acquired company's architecture docs and may represent a third-party vendor or legacy integration.

**Affected Resources:**
- Acquired: `arn:aws:iam::123456789012:role/VendorIntegrationRole`
- Trusted External Account: `999988887777`
- ExternalId Present: No
- Last Assumed: 2024-09-22T08:15:00Z

**Recommended Resolution:** Investigate the external account relationship with the acquired team. If it is a legitimate vendor, migrate to a parent-managed vendor access pattern using IAM Roles Anywhere or a dedicated vendor account within the organization. If orphaned, revoke the trust.

---

## Security Group Overlaps

### CRITICAL: Security group allows SSH from 0.0.0.0/0

**Description:** Security group 'sg-0abcdef1234567890' in the acquired account allows inbound SSH (port 22) from 0.0.0.0/0 (all IPv4 addresses). This violates the parent account's security baseline which requires SSH access restricted to corporate CIDR ranges or bastion hosts only.

**Affected Resources:**
- Acquired: `sg-0abcdef1234567890`
- Rule: TCP port 22 from 0.0.0.0/0
- Parent Baseline Maximum: 10.200.0.0/16
- Associated Instances: `i-0123456789abcdef0`, `i-0fedcba9876543210`

**Recommended Resolution:** Restrict the SSH ingress rule to the corporate VPN CIDR range (e.g., 10.200.0.0/16) or replace with AWS Systems Manager Session Manager for shell access. Remove the 0.0.0.0/0 rule immediately as a critical remediation.

---

## Resource Quota Conflicts

### MEDIUM: Elastic IPs per region exceeds default quota when combined

**Description:** The acquired account uses 3 Elastic IPs and the parent account uses 5 Elastic IPs in us-east-1. The combined total of 8 exceeds the default regional quota of 5 EIPs per account. Merging workloads into a single account will require a quota increase request.

**Affected Resources:**
- Acquired: 3 EIPs in us-east-1
- Parent: 5 EIPs in us-east-1
- Combined: 8 (exceeds default quota of 5)
- Service Quotas Code: L-0263D0A3

**Recommended Resolution:** Submit a Service Quotas increase request for Elastic IPs in us-east-1 to at least 10 before migration. Review whether all EIPs are actively attached — release any unattached EIPs to reduce the combined count.

---

## Analysis Warnings

| Analyzer | Message |
|----------|---------|
| ResourceQuotaAnalyzer | Unable to retrieve Service Quotas for AWS::RDS::DBInstance in eu-west-1 — AccessDenied. Quota conflicts in that region may be underreported. |
