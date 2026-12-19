# Management-account mapping: account 222222222222

Parent organization `o-exampleorg1`, management account `111111111111`. Control Tower: enabled.

## Target OU

**`Root/Acquisitions`** (create) [MEDIUM, owner management-account-admin]. No onboarding OU found. Create 'Acquisitions' under the root with a restrictive SCP, enrol the account there, then move it to its workload OU.

Action: Create 'Root/Acquisitions' under 'Root', register it in Control Tower, and attach a restrictive onboarding SCP before the account is moved in.

## SCPs on the path

| Policy | Attached to |
|---|---|
| FullAWSAccess (`p-FullAWSAccess`) | Root |
| ApprovedRegionsOnly (`p-regions01`) | Root |
| DenyRedshiftAndIamUsers (`p-nowarehouse`) | Root |

### What they deny or break

| Severity | Owner | Policy | Denied | Affects | Action |
|---|---|---|---|---|---|
| HIGH | platform-team | ApprovedRegionsOnly | eu-west-1, sa-east-1 | 1 x AWS::EC2::Instance | Migrate the resources to an allowed Region (us-east-1, us-east-2), or choose an OU whose SCPs allow these Regions. |
| HIGH | platform-team | DenyRedshiftAndIamUsers | redshift | 1 x AWS::Redshift::Cluster | Move the account to an OU that allows these services, ask for an SCP exception, or retire the resources. |
| MEDIUM | platform-team | DenyRedshiftAndIamUsers | iam:CreateUser | 1 x AWS::IAM::Role | Find automation that calls these actions (CloudTrail event history) and change it, or ask for an exception before the move. |

## Control Tower controls that will flag the account

| Severity | Owner | Controls | Flags | Action |
|---|---|---|---|---|
| HIGH | acquired-account-admin | AWS Config is managed by Control Tower (2) | Existing Config recorders in ['us-east-1']. | Export Config history, then stop and delete the recorder and delivery channel in every governed Region before enrolment (runbook phase P01). |
| HIGH | platform-team | Region deny control (1) | Resources in Regions that are not governed: ['eu-west-1', 'sa-east-1']. | Add the Regions to the landing zone, or move the resources. |
| LOW | security-admin | CloudTrail is managed by Control Tower (1) | Account-level trails duplicate the organization trail: ['legacy-trail']. | Keep the trails until the central log archive is confirmed, then delete them (P10). |
| INFO | platform-team | Change-prohibited control: IAM roles named aws-controltower-* (1) | 0 matching resources exist in the account. | Nothing to do. Control Tower creates these resources during enrolment. |
| INFO | platform-team | Change-prohibited control: Lambda functions named aws-controltower-* (1) | 0 matching resources exist in the account. | Nothing to do. Control Tower creates these resources during enrolment. |

## Shared jobs taken over by parent accounts

| Severity | Owner | Job | Parent account | Found by | In the acquired account | Action |
|---|---|---|---|---|---|---|
| INFO | security-admin | log_archive | Log Archive `555555555555` | account named 'Log Archive' | Trails: ['legacy-trail']; Config recorders in 1 Region(s). | CloudTrail and Config delivery move to the central log archive. |
| INFO | security-admin | audit_security | Audit `333333333333` | account named 'Audit' | GuardDuty in 2 Region(s); Security Hub in 0 Region(s). | The delegated administrator enrols the account in GuardDuty and Security Hub. |
| INFO | network-admin | network | Network Hub `666666666666` | account named 'Network Hub' | Own VPCs and no shared network account. | Attach the account's VPCs to the shared transit gateway and allocate CIDRs from IPAM. |
| INFO | identity-admin | identity_center | Management `111111111111` | IAM Identity Center is enabled; it is administered from the management account | IAM roles and users inside the account. | Create permission sets and assign groups to the account. |

## Network ranges

| Severity | Owner | VPCs | Range | Overlaps | Proposed range | Action |
|---|---|---|---|---|---|---|
| CRITICAL | network-admin | vpc-0aaa0000000000001 (us-east-1) | 10.0.0.0/16 | 10.0.0.0/16 (us-east-1) | 10.1.0.0/16 | Re-address before the network join: build a new VPC on 10.1.0.0/16, move the workloads, then retire vpc-0aaa0000000000001. Do not attach it to the transit gateway while it overlaps. |
| CRITICAL | network-admin | vpc-0aaa0000000000002 (us-east-1) | 10.0.5.0/24 | 10.0.0.0/16 (us-east-1) | 10.2.0.0/24 | Re-address before the network join: build a new VPC on 10.2.0.0/24, move the workloads, then retire vpc-0aaa0000000000002. Do not attach it to the transit gateway while it overlaps. |
| LOW | network-admin | vpc-0def0000000000002, vpc-0def0000000000001 (eu-west-1, us-east-1) | 172.31.0.0/16 (default) | 172.31.0.0/16 (us-east-1) | - | Default VPCs. Do not attach them to the transit gateway. Delete them after checking nothing runs in them (runbook phase P10). |
| INFO | network-admin | vpc-0aaa0000000000003 (eu-west-1) | 10.50.0.0/16 | none | - | Keep this range and register it in IPAM before the transit gateway attachment. |

## Identity mapping

| Severity | Owner | Source | Treatment | Permission set | Group | Action |
|---|---|---|---|---|---|---|
| HIGH | identity-admin | iam_role: Admin | map_to_permission_set | AdministratorAccess | Acq-222222222222-AdministratorAccess | Administrator access: give it to a small break-glass group with approval, not to everyone. Create permission set 'AdministratorAccess', assign group 'Acq-222222222222-AdministratorAccess' to the account, then stop using the role for people. |
| MEDIUM | identity-admin | saml_federation: CorpSamlOps | map_to_permission_set | PowerUserAccess | Acq-222222222222-PowerUserAccess | Connect the acquired company's identity provider to IAM Identity Center (or map its groups), then retire the SAML provider after the cutover. |
| MEDIUM | security-admin | external_trust: PartnerAccess | review | - | - | Ask the owner of the trusted account whether the access is still needed. Remove it, or add an aws:PrincipalOrgID or ExternalId condition. |
| MEDIUM | identity-admin | iam_role: ReadOnlyDev | map_to_permission_set | ReadOnlyAccess | Acq-222222222222-ReadOnlyAccess | Create permission set 'ReadOnlyAccess', assign group 'Acq-222222222222-ReadOnlyAccess' to the account, then stop using the role for people. |
| MEDIUM | identity-admin | iam_users: IAM users | inventory | - | - | List the IAM users (runbook step P09-01), create matching Identity Center users or groups, and plan to delete the IAM users and access keys. |
| LOW | platform-team | oidc_federation: CiDeploy | review | - | - | Workload identity. Keep it. Check the trust conditions (audience and subject) still match after the move. |
| LOW | acquired-account-admin | acquirekit_role: AcquireKitReadOnlyRole | retire | - | - | Delete the AcquireKit role stack after the migration is verified (runbook phase P10). |
| INFO | application-owner | service_roles: api-handler-exec | keep | - | - | Keep them. They belong to the account's workloads and do not map to Identity Center. |
