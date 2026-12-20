# Live test plan

This plan is for the first runs against real AWS accounts. Its goal is to evaluate individual acquired accounts so they can be merged into a new or existing AWS Organization or Control Tower landing zone. Every scenario says what you should see and what counts as a pass. The first live run and what it left open are in [Known limitations of 0.1.0](#known-limitations-of-010).

All account IDs below are placeholders. Replace each `<...>` with your own value and keep real IDs, ExternalIds and credentials out of files in this repository.

## Rules for every scenario

1. Use sandbox accounts, not production. If you cannot tell, treat the account as production and do not run.
2. AcquireKit only reads. Section S7 proves that from CloudTrail. Stop and report if any scenario shows a write call.
3. Run one scenario at a time and keep its output folder. Copy outputs out of the account only as reports.
4. After a failed step, do not edit the roles' Deny statements to make it pass. Report the missing read permission.

## What you must supply

| Item | Needed for | Example form | Notes |
|------|-----------|--------------|-------|
| Parent account ID | All | `<PARENT_ACCOUNT_ID>` | Hosts the stacks, the Lambda tools and the AgentCore agent. Also the account the operator signs in to |
| Acquired account IDs | S1 to S7 | `<ACQUIRED_ACCOUNT_A>`, `<ACQUIRED_ACCOUNT_B>` | S1: one. S2: two or more. S5 and S6 reuse one of them |
| Acquired Organization (management or delegated administrator account) and its member account IDs | S3 | `<ACQUIRED_ORG_MANAGEMENT_ACCOUNT>`, `<ACQUIRED_MEMBER_1>`, `<ACQUIRED_MEMBER_2>` | At least two member accounts besides the management account |
| Parent Organization or Control Tower landing zone: management account and one representative member account (shared network or a workload account) | S4 | `<PARENT_ORG_MANAGEMENT_ACCOUNT>`, `<PARENT_LZ_ACCOUNT>` | An existing landing zone is enough. Nothing is created in it except the read-only role |
| Region | All | `<REGION>` | One Region for the deploy and Bedrock. The scan itself covers every enabled Region unless you pass `--regions` |
| AWS CLI profile or role for each account | All | `parent-operator`, `acquired-a-admin`, ... | The parent profile must be a role without a path (for example not an SSO reserved role) so the read-only role can name it as the trusted principal |
| ExternalId per acquired account (or one for a StackSet) | All | output of `acquirekit gen-external-id` | At least 16 characters. Pass it with the `ACQUIREKIT_EXTERNAL_ID` variable or `--external-id-file` (a path outside the repository, mode 600). A `--external-id` flag value shows in `ps` and in shell history, so use it only for a throwaway test value. Never put it in a file in the repository |
| Bedrock model access | S1 to S5 with `run` or `plan` | Claude Sonnet enabled in `<REGION>` of the parent account | Needed by `assess` and `plan`. Without it, run `discover` and `conflicts` only |
| Cost Explorer enabled in each acquired account | Cost data | | New accounts need up to 24 hours after enabling. Otherwise add `--no-cost` |
| CDK bootstrapped parent account | Agent path only | | The scenarios use the command line. The deployed agent is optional (see the end of S1) |

## Cost note

The command-line scenarios cost about **$3 for a two-account run** (Bedrock tokens for `assess` and `plan`, measured in a live test: 14 calls, $3.09) plus **$0.01 per account** for the Cost Explorer call. See [COST.md](COST.md) for the method. Scenarios that stop at `discover` and `conflicts` cost only the Cost Explorer call. Reading a sandbox account makes thousands of describe and list calls, which are free.

Other costs come from what you create to test: empty VPCs, subnets, security groups, IAM roles and idle Lambda functions are free; do not create NAT gateways, load balancers or databases for these tests. Deploying the stacks (S1, last step) adds a few cents of Lambda, AgentCore and CloudWatch use per run. A throwaway Control Tower landing zone (S4, only if you have none) bills for AWS Config and CloudTrail across its accounts; use an existing one. Run S7 cleanup to remove everything you created.

## Common setup (do once)

1. Install the CLI (no deploy needed for S1 to S7):

   ```bash
   python3 -m venv .venv && source .venv/bin/activate
   pip install -e ".[dev]"
   acquirekit demo --output-dir ./demo-output   # offline check, no AWS
   ```

2. Pick the principal that runs the scans: a role in the parent account, for example `<PARENT_OPERATOR_ROLE_ARN>`. The customer role trusts a list of parent roles (`TrustedRoleArns`): your operator role, and for the deployed agent `AcquireKitDiscoveryRole`, `AcquireKitTrackerRole` and `AcquireKitLandingZoneRole`. It trusts them only when the ExternalId matches and the caller is in the parent account. A role you list must already exist in the parent account.
3. In each acquired account, deploy the read-only role. Run with that account's credentials:

   ```bash
   export PARENT_ACCOUNT_ID=<PARENT_ACCOUNT_ID>
   export OPERATOR_ROLE_ARN=<PARENT_OPERATOR_ROLE_ARN>
   # To run the optional deployed-agent step later, deploy the parent stacks first and keep the
   # defaults below, so AcquireKitDiscoveryRole, AcquireKitTrackerRole and
   # AcquireKitLandingZoneRole are trusted too. If
   # they do not exist yet, skip them now and re-run this script after the deploy:
   export DISCOVERY_ROLE_ARN=""
   export TRACKER_ROLE_ARN=""
   export EXTERNAL_ID="$(acquirekit gen-external-id)"
   aws sts get-caller-identity           # Account must be the acquired account
   deploy/scripts/setup_cross_account_role.sh
   ```

   The script sets `TrustedRoleArns` to `OPERATOR_ROLE_ARN`, `DISCOVERY_ROLE_ARN` and `TRACKER_ROLE_ARN` (whichever are not empty), or to `TRUSTED_ROLE_ARNS` if you set that comma-separated list yourself. Keep one `EXTERNAL_ID` per account in your secret store. The script prints the role ARN, `arn:aws:iam::<ACQUIRED_ACCOUNT>:role/AcquireKitReadOnlyRole`.
4. Add a profile that assumes it, to use as ground truth (read the account yourself with the same permissions):

   ```ini
   [profile acquired-a-readonly]
   role_arn = arn:aws:iam::<ACQUIRED_ACCOUNT_A>:role/AcquireKitReadOnlyRole
   external_id = <EXTERNAL_ID_A>
   source_profile = parent-operator
   role_session_name = ground-truth
   ```

   Put the `external_id` in your own `~/.aws/config`, not in the repository.
5. Confirm who you are before each scenario: `aws sts get-caller-identity`.

Reports are written under `./live-test/<scenario>/`. Do not commit them.

---

## S1. One standalone acquired account against a parent baseline file

**Goal.** One acquired account, scanned and compared with a parent baseline you can keep in a file: the parent inventory JSON for conflicts and a security baseline JSON for the scorecard.

**Accounts.** Parent `<PARENT_ACCOUNT_ID>` (operator only). Acquired `<ACQUIRED_ACCOUNT_A>`.

**Setup.**

1. Common setup steps 1 to 5 for `<ACQUIRED_ACCOUNT_A>`.
2. Parent baseline inventory: scan the parent the same way (deploy the role in the parent account, or any representative parent account) so the file is real:

   ```bash
   acquirekit discover --target-account <PARENT_ACCOUNT_ID> \
     --role-arn arn:aws:iam::<PARENT_ACCOUNT_ID>:role/AcquireKitReadOnlyRole \
     --external-id "$EXTERNAL_ID_PARENT" --output-dir ./live-test/parent
   ```

   Without a parent account to scan, use `tests/fixtures/sample_parent_baseline.json` to exercise the commands; its conflicts say nothing about your accounts.
3. Security baseline: start from `acquirekit/baselines/security_baseline.json`, copy it to `./live-test/security_baseline.json` and edit the copy to match the parent's rules.

**Commands.**

```bash
mkdir -p live-test/s1
export ACQUIREKIT_EXTERNAL_ID="$EXTERNAL_ID_A"   # preferred over --external-id: not in ps
acquirekit discover --target-account <ACQUIRED_ACCOUNT_A> \
  --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_A>:role/AcquireKitReadOnlyRole \
  --regions <REGION> --output-dir ./live-test/s1
acquirekit run --inventory ./live-test/s1/inventory.json \
  --parent-inventory ./live-test/parent/inventory.json \
  --parent-account-id <PARENT_ACCOUNT_ID> \
  --baseline ./live-test/security_baseline.json --output-dir ./live-test/s1
```

Run `acquirekit run --dry-run ...` first to see the planned calls and the worst-case Bedrock tokens. Add `--token-budget 50000` to refuse a run above that.

**Expected output.** In `./live-test/s1/`: `inventory.json` and `.md`, `scorecard.json` and `.md`, `conflict_report.json` and `.md`, `merge_plan.json` and `.md` (plus `.mmd` and `.dot`), `tracker_status.json` and `.md`, and `report.html`. Every finding has a severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `INFO`) and a recommended resolution.

**Pass criteria.**

- Exit code 0 from both commands. No Python traceback in the output.
- `inventory.json` validates: `python -c "from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory as E; E.model_validate_json(open('live-test/s1/inventory.json').read())"`.
- Ground truth: the VPC, IAM role and S3 bucket counts in the inventory equal what the same role sees:
  `aws ec2 describe-vpcs --region <REGION> --profile acquired-a-readonly --query 'length(Vpcs)'`,
  `aws iam list-roles --profile acquired-a-readonly --query 'length(Roles)'`, `aws s3api list-buckets --profile acquired-a-readonly --query 'length(Buckets)'`.
- The scorecard, conflict report and merge plan each open without error and name the account ID.
- `inventory.json` and the reports contain no Lambda environment variable value (they show `[REDACTED]`) and no ExternalId: `grep -c "$EXTERNAL_ID_A" -r live-test/s1` prints 0 for every file.
- A person who knows the account reads `merge_plan.md` and rates it useful and accurate. Note what is wrong.

**Optional, deployed agent.** The agent's Lambda runs as `AcquireKitDiscoveryRole`, so the customer role must trust that role, not only your operator role.

1. After the parent stacks are deployed (no Docker: see [QUICKSTART.md](QUICKSTART.md), Part 3), re-run the role script in the acquired account so `TrustedRoleArns` holds both your operator role and the Lambda roles (it updates the stack in place):

   ```bash
   export PARENT_ACCOUNT_ID=<PARENT_ACCOUNT_ID> EXTERNAL_ID=<the same ExternalId as before>
   export OPERATOR_ROLE_ARN=<PARENT_OPERATOR_ROLE_ARN>
   unset DISCOVERY_ROLE_ARN TRACKER_ROLE_ARN LANDING_ZONE_ROLE_ARN   # use the defaults: the three Lambda roles
   deploy/scripts/setup_cross_account_role.sh
   ```

2. Store the ExternalId as the secret `acquirekit/external-id/<ACCOUNT_ALIAS>`.
3. Ask for one Region. A scan is one Lambda call and a Lambda call stops after 900 seconds, so a multi-Region account can time out:

   ```bash
   acquirekit agent invoke --prompt "Discover and assess account <ACQUIRED_ACCOUNT_A> using alias <ACCOUNT_ALIAS>, regions <REGION> only"
   ```

   The discovery tool takes `regions` as a comma-separated string, so the agent scans only `<REGION>`. If the agent reports a timeout, scan with the command line instead.

Pass: a reply that cites `s3://` report files in the outputs bucket, and the same resource counts as above.

**Cleanup.** Delete `./live-test/s1`. Keep the role for S2 to S7, or remove it as in S7.

---

## S2. Several standalone acquired accounts

**Goal.** Repeat S1 for two or more unrelated accounts and compare results.

**Accounts.** Parent `<PARENT_ACCOUNT_ID>`; acquired `<ACQUIRED_ACCOUNT_A>`, `<ACQUIRED_ACCOUNT_B>` (and more if you have them), each with its own ExternalId.

**Setup.** Common setup steps 3 and 4 in each account.

**Commands.**

```bash
for pair in "A:<ACQUIRED_ACCOUNT_A>:$EXTERNAL_ID_A" "B:<ACQUIRED_ACCOUNT_B>:$EXTERNAL_ID_B"; do
  IFS=: read -r name account ext <<<"$pair"
  mkdir -p "live-test/s2/$name"
  acquirekit run --target-account "$account" \
    --role-arn "arn:aws:iam::${account}:role/AcquireKitReadOnlyRole" \
    --external-id "$ext" --regions <REGION> \
    --parent-inventory ./live-test/parent/inventory.json \
    --parent-account-id <PARENT_ACCOUNT_ID> --output-dir "live-test/s2/$name"
done
```

**Expected output.** One folder per account with the files from S1. A failure in one account does not stop the loop's next account.

**Pass criteria.**

- Each account passes the S1 criteria on its own.
- Each report names its own account ID. No inventory contains a resource ID from the other account.
- Stop one account on purpose (wrong ExternalId for B): B fails with a clear AssumeRole error and A's output is unchanged.
- The ExternalId for A does not work for B (the role in B rejects it).

**Cleanup.** Delete `./live-test/s2`.

---

## S3. An acquired company with its own Organization

**Goal.** Scan every member account of the acquired company's Organization from the parent operator role, without a scan role of your own in the acquired Organization.

**Accounts.** The acquired Organization: management account (or delegated administrator for Organizations) `<ACQUIRED_ORG_MANAGEMENT_ACCOUNT>` and at least two members `<ACQUIRED_MEMBER_1>`, `<ACQUIRED_MEMBER_2>`.

**Two ways to run it.**

| Mode | Command | Who lists the accounts | Who the member role must trust |
|------|---------|------------------------|--------------------------------|
| Two-hop (normal) | `discover-org --org-account <ACQUIRED_ORG_MANAGEMENT_ACCOUNT>` | `AcquireKitReadOnlyRole` in the acquired management account, assumed from the parent operator role | The parent operator role |
| One-hop | `discover-org` | The credentials you run with (they must be in the acquired management or delegated administrator account) | That same role |

The test covers two-hop. Run one-hop only if your rules put a scan role in the acquired management account.

**Setup.**

1. In the acquired management account, deploy the single-account role (`deploy/scripts/setup_cross_account_role.sh`, Common setup step 3 with that account's credentials). It allows `organizations:Describe*` and `organizations:List*`, which is all the account list needs. Use the same ExternalId as for the members, or a different one and pass it with `--org-external-id-file`. The management account is not a StackSet target, so this also lets you scan the management account itself.
2. In the acquired management account (or delegated administrator), create a service-managed StackSet from `acquirekit/iam/stackset_role.yaml` with `CAPABILITY_NAMED_IAM`. Parameters: `ParentAccountId` = `<PARENT_ACCOUNT_ID>`, `TrustedRoleArns` = `<PARENT_OPERATOR_ROLE_ARN>`, `ExternalId` = one value for all members. Target the OU with the member accounts.
3. Confirm the roles exist: `aws iam get-role --role-name AcquireKitReadOnlyRole` in each member.

**Commands.** With the parent operator role:

```bash
export ACQUIREKIT_EXTERNAL_ID="$EXTERNAL_ID_ORG"
acquirekit discover-org --org-account <ACQUIRED_ORG_MANAGEMENT_ACCOUNT> \
  --regions <REGION> --exclude <ACQUIRED_ACCOUNT_TO_SKIP> \
  --output-dir ./live-test/s3
```

**Expected output.** `./live-test/s3/index.md` and `index.json`, and one `./live-test/s3/<account-id>/inventory.json` per scanned member. The index lists each account as `scanned` or `failed` with the error.

**Pass criteria.**

- Every member that has the role is `scanned`, and each inventory passes the S1 validation.
- The management account is `scanned` if you deployed the role there (step 1), otherwise `failed` (no role). Either is expected.
- The first call in CloudTrail of the acquired management account is `AssumeRole` by your operator role with session name `AcquireKitOrgList`, followed by `ListAccounts`.
- An account you exclude, or one where you removed the role, is skipped or `failed` while the rest finish. Record the exit code you see when an account fails.
- The count of `scanned` plus `failed` plus excluded equals the number of active accounts: `aws organizations list-accounts --query "length(Accounts[?Status=='ACTIVE'])"` (run in the acquired management account).

**Cleanup.** Delete the StackSet instances, then the StackSet, then the role stack in the management account, then `./live-test/s3`.

---

## S4. Check an acquired account against a parent Organization or Control Tower landing zone

**Goal.** Judge how an acquired account fits the parent's Organization or landing zone before it is invited or enrolled. AcquireKit only reads. It does not move, invite or enrol an account.

**What the check reads.** In the parent Organization: OUs, SCPs, resource control policies (RCPs), declarative EC2 policies, trusted-access services, delegated administrators, and, when Control Tower exists, the landing zone, its governed Regions, drift, enabled controls and enabled baselines. In the acquired account: organization membership, root user access keys and MFA, CloudTrail trails, Config recorders, GuardDuty and Security Hub administrators, default VPCs, and the Regions and services in use. It suggests a target OU. Details: [Landing-zone check](architecture/landing-zone.md).

**Accounts.** Parent Organization management account (or a delegated administrator for policies) `<PARENT_ORG_MANAGEMENT_ACCOUNT>`, and one member that represents the landing zone, such as the shared network or a standard workload account `<PARENT_LZ_ACCOUNT>`. Acquired `<ACQUIRED_ACCOUNT_A>` (from S1).

**Setup.**

1. Credentials for `<PARENT_ORG_MANAGEMENT_ACCOUNT>` that can read Organizations and Control Tower. `acquirekit/iam/parent_role.json` creates `AcquireKitParentReaderRole` with exactly those read actions (the same 14 actions as the landing-zone Lambda role, no wildcards). Deploy it in the management account with `DiscoveryRoleArn` set to your operator role. Organization policies can only be read from the management account or a delegated administrator, so a member account sees an empty policy list and the report says so in its warnings.
2. In `<PARENT_LZ_ACCOUNT>`, deploy the read-only role with the single-account template (Common setup step 3). For the shared-network case, also scan the account that owns the Transit Gateway and IP plan. CIDR conflicts are only visible against VPCs you scan, so scan every account whose address space the acquired VPCs must not overlap, and run the conflict step once per parent account.
3. Copy `acquirekit/baselines/security_baseline.json` to `./live-test/lz_baseline.json` and change the required settings to the landing zone's: the Organization trail, AWS Config in all Regions, required tags, encryption defaults, and so on.

**Commands.**

```bash
mkdir -p live-test/s4
# 1. The parent Organization, with the management-account role (read-only calls):
acquirekit landing-zone collect-org --output-dir ./live-test/s4 --region <REGION>
# 2. The acquired account (uses S1's inventory for the Region list):
export ACQUIREKIT_EXTERNAL_ID="$EXTERNAL_ID_A"
acquirekit landing-zone collect-account --target-account <ACQUIRED_ACCOUNT_A> \
  --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_A>:role/AcquireKitReadOnlyRole \
  --inventory ./live-test/s1/inventory.json --output-dir ./live-test/s4
# 3. The check:
acquirekit landing-zone check --inventory ./live-test/s1/inventory.json \
  --org-snapshot ./live-test/s4/organization_snapshot.json \
  --account-state ./live-test/s4/account_state.json --output-dir ./live-test/s4
# 4. Parent landing-zone account for CIDR conflicts, then the full run with the landing-zone report in the plan:
export ACQUIREKIT_EXTERNAL_ID="$EXTERNAL_ID_LZ"
acquirekit discover --target-account <PARENT_LZ_ACCOUNT> \
  --role-arn arn:aws:iam::<PARENT_LZ_ACCOUNT>:role/AcquireKitReadOnlyRole --output-dir ./live-test/s4/parent
acquirekit run --inventory ./live-test/s1/inventory.json \
  --parent-inventory ./live-test/s4/parent/inventory.json \
  --parent-account-id <PARENT_LZ_ACCOUNT> \
  --org-snapshot ./live-test/s4/organization_snapshot.json \
  --account-state ./live-test/s4/account_state.json \
  --baseline ./live-test/lz_baseline.json --output-dir ./live-test/s4/result
```

**Agent step (after the S1 deploy).** Run it only if the stacks are deployed in `<PARENT_ORG_MANAGEMENT_ACCOUNT>` (or a delegated administrator) and the customer role trusts `AcquireKitLandingZoneRole`:

```bash
acquirekit agent invoke --prompt "Scan account <ACQUIRED_ACCOUNT_A> (alias <ALIAS_A>, role arn:aws:iam::<ACQUIRED_ACCOUNT_A>:role/AcquireKitReadOnlyRole), then check whether it can join our AWS Organization landing zone. Give the findings by severity and the suggested target OU."
```

Pass: the reply gives finding counts and a target OU from the `landing-zone` tool; `s3://<outputs bucket>/landing_zone/<run id>/landing_zone_report.json` exists; the finding IDs match the CLI result above; the agent never asks for an ExternalId; the Lambda log has no ExternalId. If the Lambda runs outside the management account, expect warnings about unreadable policies and compare only the findings that do not need them.

**Expected output.** `landing_zone_report.json` and `.md` with findings and a suggested target OU, a scorecard against the landing-zone baseline, a conflict report against the landing-zone account, and a merge plan whose "Landing-Zone Readiness" section lists the findings. `report.html` has a "Landing zone" section.

**Pass criteria.**

- The OUs and policies in `organization_snapshot.json` match the console: `aws organizations list-organizational-units-for-parent` and `list-policies --filter SERVICE_CONTROL_POLICY`. The `warnings` list is empty, or each entry is an API you know your role cannot call.
- With Control Tower: `control_tower.enabled` is true, `governed_regions` match the landing zone settings page, and the enabled controls on one OU match the console.
- Findings you can check by hand: an SCP that denies a service the account uses gives `LZ-SCP-<service>`; an existing Config recorder gives `LZ-CT-001`; resources in a Region the landing zone does not govern give `LZ-CT-005`; an acquired account in another Organization gives `LZ-ORG-002`. Make at least one of them true on purpose and see it appear, then undo it and see it go.
- The scorecard findings change when you tighten `lz_baseline.json` and disappear when you relax it. A VPC CIDR you know overlaps with the landing-zone account appears as `CIDR_OVERLAP`.
- A landing-zone architect reads the suggested target OU and the findings and says whether they are right. Record every finding that is wrong or missing. Limits to expect: policy reading covers unconditional `Deny` statements and Region conditions in SCPs, and conditional statements are not evaluated.

**Cleanup.** Remove the role from `<PARENT_LZ_ACCOUNT>` as in S7, and `AcquireKitParentReaderRole` if you created it for this test. Delete `./live-test/s4`.

---

## S5. Conflict case: overlapping CIDR, naming collision, IAM conflict

**Goal.** Prove that known, seeded conflicts are found. The acquired account is a sandbox where you create the seeds.

**Accounts.** Acquired sandbox `<ACQUIRED_ACCOUNT_A>` (or a dedicated `<ACQUIRED_SANDBOX>`), and the parent account or landing-zone account whose inventory you use from S1 or S4.

**Setup.** Look at the parent inventory first and note one VPC CIDR, one IAM role name and one Lambda function name with its Region. Then create these in the acquired account, using an administrator profile (this scenario writes to the sandbox, not by AcquireKit):

| Seed | What to create | Expected finding |
|------|---------------|------------------|
| CIDR overlap | A VPC in `<REGION>` with the same CIDR as the parent VPC (for example the parent's `<PARENT_VPC_CIDR>`), plus a second VPC with a CIDR inside it | `CIDR_OVERLAP`. `CRITICAL` for VPC-level overlap, `HIGH` for subnet-level |
| Naming collision, IAM role | An IAM role with the same name as a parent role (case-sensitive) | `NAMING_COLLISION`, `HIGH` |
| Naming collision, Lambda | A Lambda function with the same name as a parent function in the same Region (a one-line no-op function) | `NAMING_COLLISION`, `MEDIUM` |
| IAM, wildcard trust | A role whose trust policy allows `"Principal": {"AWS": "*"}` (IAM refuses a bare `"Principal": "*"` in a trust policy) with a condition that blocks use (for example `aws:PrincipalOrgID` of a non-existing Organization ID) | `IAM_CONTRADICTION`, `CRITICAL` |
| IAM, external account | A role trusting `arn:aws:iam::<UNRELATED_ACCOUNT_ID>:root` | `IAM_CONTRADICTION`, `HIGH` |
| IAM, broad policy | A role with `AdministratorAccess` attached | `IAM_CONTRADICTION`, `HIGH` |

S3 bucket names are global, so two accounts cannot hold the same bucket name. The S3 naming check cannot be seeded live; it is covered by the unit tests.

**Commands.**

```bash
mkdir -p live-test/s5
acquirekit discover --target-account <ACQUIRED_ACCOUNT_A> \
  --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_A>:role/AcquireKitReadOnlyRole \
  --external-id "$EXTERNAL_ID_A" --regions <REGION> --output-dir ./live-test/s5
acquirekit conflicts --acquired ./live-test/s5/inventory.json \
  --parent ./live-test/parent/inventory.json --output-dir ./live-test/s5
```

**Expected output.** `conflict_report.json` and `.md` with one entry per seed, each with a severity, both sides' IDs and a `recommended_resolution`.

**Pass criteria.**

- Every seed in the table appears exactly once with the stated type and severity.
- No seed is missed and no entry names a resource that does not exist (compare each entry's resource ID with the console).
- The summary counts in the report equal the number of entries.
- Delete one seed, re-run, and its entry disappears (no stale result).
- Run `acquirekit run ...` on the same inventory. The merge plan puts the `CRITICAL` conflicts in the first phase.

**Cleanup.** Delete every seed you created: the VPCs (and their subnets), the roles, the Lambda function. Confirm with `aws ec2 describe-vpcs`, `aws iam list-roles` and `aws lambda list-functions` that only your original resources remain.

---

## S6. Least privilege and denied permissions

**Goal.** Show that a scan with missing permissions degrades gracefully: it records each denied call and carries on. Show that a wrong ExternalId fails cleanly.

**Accounts.** A sandbox acquired account `<ACQUIRED_ACCOUNT_A>`. Admin access to change its role stack.

**Setup.**

1. Create a managed policy `AcquireKitS6Boundary` in the acquired account:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {"Effect": "Allow", "Action": "*", "Resource": "*"},
       {"Effect": "Deny", "Action": ["rds:Describe*", "elasticache:Describe*", "lambda:List*"], "Resource": "*"}
     ]
   }
   ```

   A permissions boundary only limits; it never adds access, so the role keeps its read-only Deny statements.
2. Update the role stack with the boundary (parameter `PermissionsBoundaryArn`), using `PERMISSIONS_BOUNDARY_ARN` with `deploy/scripts/setup_cross_account_role.sh`, run with the acquired account's credentials.
3. Have a baseline run from S1 for the same account so you can compare.

**Commands.**

```bash
mkdir -p live-test/s6
acquirekit discover --target-account <ACQUIRED_ACCOUNT_A> \
  --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_A>:role/AcquireKitReadOnlyRole \
  --external-id "$EXTERNAL_ID_A" --output-dir ./live-test/s6
acquirekit assess --inventory ./live-test/s6/inventory.json \
  --baseline acquirekit/baselines/security_baseline.json --output-dir ./live-test/s6
# wrong ExternalId:
acquirekit discover --target-account <ACQUIRED_ACCOUNT_A> \
  --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_A>:role/AcquireKitReadOnlyRole \
  --external-id "wrong-external-id-0123456789" --output-dir ./live-test/s6-bad
```

**Expected output.** The first command finishes. `inventory.json` has `warnings` entries with `error_code` `AccessDenied` for RDS, ElastiCache and Lambda, and lists everything else. The scorecard renders. The last command fails at AssumeRole.

**Pass criteria.**

- Exit code 0 for the first two commands, no traceback.
- Every service you denied has a warning. Services you did not deny have the same resource counts as the S1 run.
- The inventory does not claim "no RDS instances"; it says the data is partial.
- The wrong-ExternalId run exits non-zero with a message that names the AssumeRole failure. The ExternalId value you typed does not appear in the output or logs.
- The Deny statements are unchanged: `aws iam get-role-policy --role-name AcquireKitReadOnlyRole --policy-name AcquireKitMutationDeny` still shows `DenyAllExceptReadOnly` and `DenySensitiveDataReads`.

**Cleanup.** Update the stack again without `PERMISSIONS_BOUNDARY_ARN`, then delete the policy `AcquireKitS6Boundary`. Delete `./live-test/s6` and `./live-test/s6-bad`.

---

## S7. Teardown and read-only proof

**Goal.** Prove from CloudTrail that AcquireKit made no write call in any acquired account, then remove everything.

**Accounts.** Every acquired account used in S1 to S6, and the parent account if you deployed stacks.

**Setup.** CloudTrail event history (management events, 90 days) is on by default in every account; you do not need a trail. Note the start and end times of the scenarios, in UTC.

**Commands.** Run for each acquired account, with that account's credentials. The scan sessions are named `AcquireKitDiscovery`.

```bash
START=<START_TIME_UTC>   # for example 2026-12-20T09:00:00Z
END=<END_TIME_UTC>
# 1. Everything the role did that was not read-only. Expect only sts:AssumeRole.
aws cloudtrail lookup-events --region <REGION> --start-time "$START" --end-time "$END" \
  --lookup-attributes AttributeKey=ReadOnly,AttributeValue=false \
  --query 'Events[].[EventName,EventSource,Username]' --output text | sort | uniq -c
# 2. The same for the scan session name.
aws cloudtrail lookup-events --region <REGION> --start-time "$START" --end-time "$END" \
  --lookup-attributes AttributeKey=Username,AttributeValue=AcquireKitDiscovery \
  --query "Events[?ReadOnly=='false'].EventName" --output text
```

Event history is per Region. Repeat for each Region the scan covered (all enabled Regions unless you used `--regions`), and for `us-east-1`, where global IAM and STS events appear. S5 and S6 seeds were written by you, not by AcquireKit; their events carry your administrator's user name and are excluded by the second command.

**Expected output.** Query 1 lists `AssumeRole` from `sts.amazonaws.com`, made by the parent operator role each time a scan session starts, and your own S5 and S6 administrator actions. Query 2 prints nothing.

**Pass criteria.**

- No event with `Username` `AcquireKitDiscovery` has `ReadOnly` false. In query 1, the only event by the parent operator role is `AssumeRole`; every other line is your own administrator.
- No `AccessDenied` events for write actions by that session (a denied write would mean AcquireKit tried one). If there are any, stop and report.
- In the parent account: no event from `AcquireKitAgentCoreRuntimeRole` calls `sts:AssumeRole`.
- The number of `AssumeRole` events matches the number of scans you ran, plus renewals of sessions longer than 1 hour.

**Teardown.**

1. Acquired accounts: delete the stack `AcquireKitReadOnlyRole` (`aws cloudformation delete-stack --stack-name AcquireKitReadOnlyRole`), or the StackSet instances and StackSet from S3. Confirm `aws iam get-role --role-name AcquireKitReadOnlyRole` returns `NoSuchEntity`.
2. Parent landing-zone account (S4): the same.
3. Parent account, if you deployed: `cd deploy/cdk && npx --yes aws-cdk@2 destroy --all -c acquired_account_ids=<ACQUIRED_ACCOUNT_A>`. The outputs bucket and the KMS key are retained by design; empty and delete the bucket and schedule the key for deletion if you are done. Delete the secrets `acquirekit/external-id/`. Delete the CDK asset objects for the agent package in the bootstrap bucket if you want the zip gone.
4. Delete the S5 and S6 seeds if you have not yet, and the `./live-test` folder.
5. Confirm nothing is left: `aws cloudformation list-stacks --stack-status-filter CREATE_COMPLETE UPDATE_COMPLETE --query "StackSummaries[?starts_with(StackName, 'AcquireKit')]"` returns an empty list in each account.

## Known limitations of 0.1.0

The first live run used three sandbox accounts. S1, S2, S4 and S7 passed. These items were not proven and ship as known limitations:

| Item | State at 0.1.0 |
|------|----------------|
| S3, acquired company with its own Organization | Not run. The two-hop scan through an acquired management account is tested with moto only. |
| S5, IAM conflicts | 4 of 7 seeds detected (CIDR overlap and naming collisions). The 3 IAM seeds were not created, so their detection and their removal on re-run are unverified live. |
| S6, permissions boundary | The wrong-ExternalId case passed. Recording boundary-denied calls as warnings is tested with moto only. |
| AgentCore Gateway | Discovery, security and landing-zone ran through the Gateway. Conflicts, merge plan and tracker ran from the CLI only. |
| Human review | No account expert has judged a merge plan, runbook or suggested target OU. Review them before you act on them. |
| Test stacks | The test deployment was built before the last fixes (output encryption, tool timeout). Redeploy from the release before you rerun any scenario. |

---

## Results sheet

Record per scenario: date, accounts (as aliases, not IDs), command, exit code, pass or fail for each criterion, the surprises, and the fixes to the code or documents. Send the findings back as issues. Open items to confirm during these runs are in [DEPLOYMENT_AGENT_GUIDE.md](DEPLOYMENT_AGENT_GUIDE.md), section 11.
