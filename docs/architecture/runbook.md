# Management-account mapping and migration runbook

`acquirekit runbook` turns the assessment into two things an administrator can act on:

1. **The mapping** (`account_mapping.json` and `.md`): what the parent organization will do to one acquired account.
2. **The runbook** (`runbook.json`, `runbook.md` and `runbook.sh`): an ordered, phased list of steps with the exact commands.

It is deterministic. It uses no model and makes no AWS call. It never runs a command. The Bedrock merge plan can add narrative on top, but nothing in the runbook depends on it. Both files are sections of the combined `report.html`.

## Inputs

| File | Written by |
|---|---|
| `inventory.json` | `acquirekit discover` |
| `organization_snapshot.json` | `acquirekit landing-zone collect-org` |
| `account_state.json` | `acquirekit landing-zone collect-account` |
| `landing_zone_report.json` | `acquirekit landing-zone check` (gives the target OU) |
| parent `inventory.json` (optional) | `acquirekit discover` on the parent account, to compare address ranges |

```bash
acquirekit runbook --inventory inventory.json --org-snapshot organization_snapshot.json \
  --account-state account_state.json --landing-zone landing_zone_report.json \
  --parent-inventory parent_inventory.json --output-dir ./outputs
```

`acquirekit run` writes the runbook too, when you give it `--org-snapshot` and `--account-state`. `--no-script` skips `runbook.sh`.

The module reads the schemas of the other modules and imports none of them. It is a CLI tool only. It has no Lambda and no Gateway tool, so the architecture diagrams do not change.

## The mapping

One model, `AccountMapping` (`acquirekit/outputs/schemas/account_mapping_schema.py`). Every row has a severity, an owner role and a recommended action.

| Section | What it says |
|---|---|
| Target OU | The OU from the landing-zone check, split into the part that exists and the part to create, with the reason |
| SCPs on the path | Every service control policy attached to the root and each OU on the way, and for each one what it would deny of what the account uses: services outside an allow list, whole services, single actions, Regions. Each row lists the affected resource types, counts, Regions and up to three example ids |
| Control Tower controls | Controls enabled on the path, and what each family flags in this account (existing Config recorders, account-level trails, resources in ungoverned Regions, `aws-controltower-*` resources). When the OU does not exist yet, the controls enabled on every existing OU are shown as expected |
| Shared jobs | Which parent account takes over log archive, audit and security tooling, network and IPAM, and IAM Identity Center. It is found by account name or by delegated administrator. When none is found the row says so and falls back to the management account |
| Network ranges | Each VPC range against every parent range. An overlap is CRITICAL and gets a proposed free range of the same size (searched in 10.0.0.0/8, then 172.16.0.0/12, then 192.168.0.0/16, skipping every parent range, every range of the account and every range already proposed). Default VPCs are LOW: delete, do not attach |
| Identity | Roles trusted by the account itself map to a permission set (AWS managed policy name, or the role name) and a group `Acq-<account>-<permission set>`. SAML roles map to permission sets too. Roles trusted by accounts outside the organization are flagged for review. Service roles are kept. OIDC roles are kept and reviewed. IAM users are not collected by discovery, so the runbook has a step that lists them |

## The runbook

`Runbook` (`acquirekit/outputs/schemas/runbook_schema.py`). Phases:

| Phase | Content |
|---|---|
| P00 Pre-flight | Sign-in checks for both accounts, IAM backup, Control Tower health, billing sign-off |
| P01 Fix blockers | Root MFA and keys, SCP decisions, Config recorders (save, then delete), GuardDuty and Security Hub of an old administrator, the `AWSControlTowerExecution` role, Control Tower repair |
| P02 Leave the old organization | Only when the account is a member of another organization, or manages its own |
| P03 Invite | Create (and register) the target OU, invite the account |
| P04 Accept | Accept the handshake in the acquired account |
| P05 Move | Move the account to the target OU |
| P06 Enroll | Control Tower enrolment (console), or a check for an organization trail when there is no landing zone |
| P07 Security baseline | GuardDuty and Security Hub members, from the delegated administrator |
| P08 Network join | Re-address overlapping VPCs, share the transit gateway, attach, accept, route |
| P09 Identity cutover | Permission sets, groups and assignments in IAM Identity Center |
| P10 Verify and clean up | Placement, security administrator, an AcquireKit re-check, default VPCs, duplicate trails, the AcquireKit role, old IAM users |
| P11 Rollback | Each earlier step's rollback, in reverse order |

Every step has:

- **who runs it**: an owner role and the account (id and label) to sign in to
- **commands**: AWS CLI with real values from the data (account ids, OU ids, Regions, VPC and subnet ids, detector ids, recorder names, permission-set names), or a console click path
- **check**: commands that print a result you can compare, and what a good result is
- **rollback**: commands and a note, and who runs them when that is a different account
- **depends on**: earlier step ids
- **hard to undo**: a mark and the reason (leaving an organization, deleting a Config recorder or root key, accepting an invitation, Control Tower enrolment, moving stateful workloads)

A value that does not exist before the run (a handshake id, an OU id created in P03, a new VPC id, a transit gateway id) is read by a command in an earlier step and kept in a shell variable. The schema checks this: a step that uses `$NAME` must have it declared in `variables` or set by an earlier step's `exports`, and a step may only depend on earlier steps. A variable lives only in the shell where it was set, so every step also lists "New shell or account?" lookup commands (read-only) that set again the variables it uses. A value that another account cannot look up (the e-mail of the account, the id of a VPC that lives in the acquired account) is a line you paste: `export NAME='<the value printed by step X>'`. Never re-run a creating step just to get its variable back.

## runbook.sh

`runbook.sh` only prints. Every step sits in a quoted here-document, so the shell copies the text and expands and runs nothing. A test runs it with fake `aws` and `acquirekit` programs and proves none is called. Redirect the output to a file, or open `runbook.md`.

## Limits

- The commands are generated from data and never run. They have not been run against a live organization. Read each command, and try the whole runbook in a test organization first.
- Control Tower enrolment and OU registration are console steps, because the Control Tower API enrols OUs, not single accounts.
- Inline policies of roles are not copied into permission sets. The step says which roles to re-create by hand.
- A new VPC only gets the subnet layout the inventory shows (shifted into the new range), or one small subnet for the transit gateway attachment. Moving the workloads is a manual step for the application owner.
- SCP matching reads the policy summaries of the landing-zone snapshot (unconditional Deny statements, allow lists, Region conditions). A Deny with other conditions is not matched.
- Owner roles are labels. The runbook does not know your team's names.
