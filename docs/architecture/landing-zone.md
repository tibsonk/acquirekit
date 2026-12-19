# Landing-zone check

The product goal is to merge an acquired account into a new or existing AWS Organization, often a
Control Tower landing zone. The landing-zone check reads both sides and says what stands in the way.
It only reads. It never invites, moves or enrols an account.

```mermaid
flowchart LR
    Org[Parent Organization<br/>Organizations + Control Tower] -->|collect-org| Snap[OrganizationSnapshot]
    Acct[Acquired account<br/>read-only role] -->|collect-account| State[AcquiredAccountState]
    Inv[EnvironmentInventory] --> Check[landing-zone check]
    Snap --> Check
    State --> Check
    Check --> Report[LandingZoneReport<br/>findings + target OU]
    Report --> Plan[MergePlan section]
    Report --> Html[report.html section]
```

The schemas are in `acquirekit/outputs/schemas/landing_zone_schema.py`. The code is in
`acquirekit/agent/tools/landing_zone/`: `collector.py` (the only AWS calls), `analyzer.py` (a pure
function) and `cli.py`. It has no Lambda. Run it from the command line.

## What is read

| Side | API calls (all list, describe or get) |
|------|--------------------------------------|
| Parent Organization | Organizations: `DescribeOrganization`, `ListRoots`, `ListOrganizationalUnitsForParent`, `ListAccountsForParent`, `ListPolicies` for `SERVICE_CONTROL_POLICY`, `RESOURCE_CONTROL_POLICY` and `DECLARATIVE_POLICY_EC2`, `DescribePolicy`, `ListTargetsForPolicy`, `ListAWSServiceAccessForOrganization`, `ListDelegatedAdministrators`, `ListDelegatedServicesForAccount` |
| Parent Control Tower | `ListLandingZones`, `GetLandingZone`, `ListEnabledControls` (per OU), `ListEnabledBaselines` |
| Acquired account | `organizations:DescribeOrganization`, `iam:GetAccountSummary`, `cloudtrail:DescribeTrails`, `config:DescribeConfigurationRecorders`, `guardduty:ListDetectors` and `GetAdministratorAccount`, `securityhub:DescribeHub` and `GetAdministratorAccount`. Default VPCs, Regions and services in use come from the inventory |

Organization policies can be listed only from the management account or a delegated administrator.
Run `collect-org` there. A failed call becomes a warning in the report, not a crash.
`AcquireKitParentReaderRole` (`acquirekit/iam/parent_role.json`) holds `organizations:Describe*`,
`organizations:List*`, `controltower:Get*` and `controltower:List*`. The acquired role needs
nothing new: its allow list already covers the calls above.

## Findings

| ID | Severity | Meaning |
|----|----------|---------|
| `LZ-ORG-001` | CRITICAL | The account manages its own Organization |
| `LZ-ORG-002` | HIGH | The account is a member of another Organization |
| `LZ-ORG-003` | INFO | The account is standalone and can accept an invitation |
| `LZ-ORG-004` | HIGH | The parent Organization does not have all features enabled |
| `LZ-ROOT-001`, `LZ-ROOT-002` | HIGH | Root access keys exist, or root MFA is off |
| `LZ-SCP-<service>` | HIGH | An unconditional SCP on the target OU path denies a service the account uses |
| `LZ-REGION-<policy>` | HIGH | An SCP Region restriction excludes Regions the account uses |
| `LZ-RCP-001`, `LZ-DECL-001` | MEDIUM | RCPs or declarative EC2 policies apply to the target OU |
| `LZ-VPC-001` | LOW | Default VPCs exist (Control Tower enrolment does not remove them) |
| `LZ-CT-001` | HIGH | A Config recorder exists. Control Tower enrolment needs none |
| `LZ-CT-002` | LOW | Account trails duplicate the landing zone trail |
| `LZ-CT-003` | MEDIUM | No Control Tower landing zone found |
| `LZ-CT-004` | HIGH | The landing zone has drifted |
| `LZ-CT-005` | HIGH or MEDIUM | The account uses Regions the landing zone does not govern (HIGH when the Region deny control is on) |
| `LZ-CT-006` | INFO | Control Tower controls apply to the target OU |
| `LZ-SEC-GuardDuty`, `LZ-SEC-SecurityHub` | MEDIUM | Another account administers the service, not the parent's delegated administrator |

Every finding has a recommended resolution.

## Target OU

The check picks the shallowest OU whose name suggests onboarding (acquisition, onboarding, incoming,
quarantine, transition, migration, staging) and is not a platform OU. Without one it suggests
creating `Root/Acquisitions`. Hold the account there with a restrictive SCP, fix the findings, then
move it to its workload OU. Use `--target-ou <OU_ID>` to check against another OU: the SCP, RCP and
control findings follow the OUs on the path from the root to that OU.

## Limits

- SCP reading covers unconditional `Deny` statements (`service:*`, `*`, and an unconditional
  `NotAction` allow list) and `aws:RequestedRegion` conditions. Other conditions are not evaluated.
- Service names come from CloudFormation resource types. A resource type missing from the inventory
  cannot trigger a finding.
- Control Tower controls are read for up to 50 OUs.
- The management account is exempt from SCPs. The check does not model that.
- Not tested against a live Organization or Control Tower.
