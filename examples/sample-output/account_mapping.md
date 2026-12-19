# Management-account mapping: account 123456789012

Parent organization `o-exampleorg1`, management account `987654321098`. Control Tower: enabled.

## Target OU

**`Root/Acquisitions`** (create) [MEDIUM, owner management-account-admin]. No onboarding OU found. Create 'Acquisitions' under the root with a restrictive SCP, enrol the account there, then move it to its workload OU.

Action: Create 'Root/Acquisitions' under 'Root', register it in Control Tower, and attach a restrictive onboarding SCP before the account is moved in.

## SCPs on the path

| Policy | Attached to |
|---|---|
| FullAWSAccess (`p-FullAWSAccess`) | Root |
| DenyUnapprovedRegions (`p-regions01`) | Root |
| DenyLambdaOutsideWorkloads (`p-nolambda1`) | Root |

### What they deny or break

| Severity | Owner | Policy | Denied | Affects | Action |
|---|---|---|---|---|---|
| HIGH | platform-team | DenyUnapprovedRegions | us-west-2 | 1 x AWS::EC2::SecurityGroup; 2 x AWS::S3::Bucket | Migrate the resources to an allowed Region (eu-west-1, us-east-1), or choose an OU whose SCPs allow these Regions. |
| HIGH | platform-team | DenyLambdaOutsideWorkloads | lambda | 1 x AWS::Lambda::Function | Move the account to an OU that allows these services, ask for an SCP exception, or retire the resources. |

## Control Tower controls that will flag the account

| Severity | Owner | Controls | Flags | Action |
|---|---|---|---|---|
| HIGH | platform-team | Region deny control (1) | Resources in Regions that are not governed: ['us-west-2']. | Add the Regions to the landing zone, or move the resources. |

## Shared jobs taken over by parent accounts

| Severity | Owner | Job | Parent account | Found by | In the acquired account | Action |
|---|---|---|---|---|---|---|
| INFO | security-admin | log_archive | log-archive `111111111111` | account named 'log-archive' | Trails: ['acquired-trail']; Config recorders in 1 Region(s). | CloudTrail and Config delivery move to the central log archive. |
| INFO | security-admin | audit_security | log-archive `111111111111` | delegated administrator for guardduty.amazonaws.com | GuardDuty in 1 Region(s); Security Hub in 0 Region(s). | The delegated administrator enrols the account in GuardDuty and Security Hub. |
| MEDIUM | network-admin | network | parent-management `987654321098` | no dedicated account found, so the management account is used | Own VPCs and no shared network account. | Attach the account's VPCs to the shared transit gateway and allocate CIDRs from IPAM. Decide which account owns this job; none was found. |
| MEDIUM | identity-admin | identity_center | parent-management `987654321098` | no dedicated account found, so the management account is used | IAM roles and users inside the account. | Create permission sets and assign groups to the account. Decide which account owns this job; none was found. |

## Network ranges

| Severity | Owner | VPCs | Range | Overlaps | Proposed range | Action |
|---|---|---|---|---|---|---|
| CRITICAL | network-admin | vpc-acq-east1 (us-east-1) | 10.0.0.0/16 | 10.0.0.0/16 (us-east-1) | 10.2.0.0/16 | Re-address before the network join: build a new VPC on 10.2.0.0/16, move the workloads, then retire vpc-acq-east1. Do not attach it to the transit gateway while it overlaps. |
| INFO | network-admin | vpc-acq-west2 (us-west-2) | 10.1.0.0/16 | none | - | Keep this range and register it in IPAM before the transit gateway attachment. |

## Identity mapping

| Severity | Owner | Source | Treatment | Permission set | Group | Action |
|---|---|---|---|---|---|---|
| HIGH | identity-admin | iam_role: AcmeAnalyticsRole | map_to_permission_set | AdministratorAccess | Acq-123456789012-AdministratorAccess | Administrator access: give it to a small break-glass group with approval, not to everyone. Create permission set 'AdministratorAccess', assign group 'Acq-123456789012-AdministratorAccess' to the account, then stop using the role for people. |
| MEDIUM | identity-admin | iam_role: AcmeAppRole | map_to_permission_set | AcmeAppRole | Acq-123456789012-AcmeAppRole | Create permission set 'AcmeAppRole', assign group 'Acq-123456789012-AcmeAppRole' to the account, then stop using the role for people. |
| MEDIUM | security-admin | external_trust: AcmePartnerAuditRole | review | - | - | Ask the owner of the trusted account whether the access is still needed. Remove it, or add an aws:PrincipalOrgID or ExternalId condition. |
| MEDIUM | identity-admin | iam_users: IAM users | inventory | - | - | List the IAM users (runbook step P09-01), create matching Identity Center users or groups, and plan to delete the IAM users and access keys. |
| INFO | application-owner | service_roles: AcmeEc2Role, AcmeLambdaRole | keep | - | - | Keep them. They belong to the account's workloads and do not map to Identity Center. |
