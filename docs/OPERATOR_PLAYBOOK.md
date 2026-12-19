# AcquireKit Operator Runbook

Steps for an operator who runs AcquireKit against an acquired AWS account. For first-time setup see [QUICKSTART.md](QUICKSTART.md).

## Before you start

- Python 3.11 or newer, with `pip install -e .` done.
- Credentials for the parent (assessing) account, with permission to assume the read-only role and to invoke the Bedrock model.
- The `AcquireKitReadOnlyRole` stack deployed in the acquired account (and in the parent account, to scan it).
- The ExternalId, kept in a secrets manager. Do not paste it in tickets or chat.
- STS sessions last one hour. Refresh credentials before a long scan.

## Procedure

1. **Deploy the role.** Run `deploy/scripts/setup_cross_account_role.sh` with acquired-account credentials. Note the role ARN it prints.

2. **Scan the acquired account.**
   ```bash
   acquirekit discover --target-account <ACQUIRED_ACCOUNT_ID> \
     --role-arn <ROLE_ARN> --external-id <EXTERNAL_ID> --output-dir ./outputs
   ```
   Check `outputs/inventory.md`: resource count, VPCs, IAM roles, and the warnings section. Warnings list resources the role could not read.

3. **Scan the parent account** the same way, with `--output-dir ./parent-outputs`.

4. **Assess security posture.**
   ```bash
   acquirekit assess --inventory ./outputs/inventory.json \
     --baseline acquirekit/baselines/security_baseline.json --output-dir ./outputs
   ```

5. **Detect conflicts.**
   ```bash
   acquirekit conflicts --acquired ./outputs/inventory.json \
     --parent ./parent-outputs/inventory.json --output-dir ./outputs
   ```
   Review CRITICAL items first (CIDR overlaps, IAM contradictions).

6. **Generate the merge plan.**
   ```bash
   acquirekit plan --inventory ./outputs/inventory.json \
     --conflicts ./outputs/conflict_report.json \
     --scorecard ./outputs/scorecard.json \
     --parent-account-id <PARENT_ACCOUNT_ID> --output-dir ./outputs
   ```
   The plan is a draft. A person who knows the environment must review it.

7. **Track progress.**
   ```bash
   acquirekit track --plan ./outputs/merge_plan.json --output-dir ./outputs
   ```
   Add `--live --role-arn <ROLE_ARN> --external-id <EXTERNAL_ID>` to read AWS Config compliance.

Steps 4 to 7 can be chained with `acquirekit run`.

## Verify the run

- Every report exists: `inventory`, `scorecard`, `conflict_report`, `merge_plan`, `tracker_status` (JSON and Markdown).
- The inventory account ID matches the account you meant to scan.
- Warnings in each report are understood or recorded.

## Troubleshooting

| Symptom | Check |
|---------|-------|
| `AccessDenied` on AssumeRole | ExternalId, role ARN, and that your caller matches the role's trusted principal |
| Many "permission" warnings | The role stack is current and the managed policies are attached |
| No AI findings in the scorecard | Bedrock access in the region and `ACQUIREKIT_MODEL_ID`. The rule-based findings are still valid |
| Plan generation fails | Bedrock access and quotas. The command retries up to three times |
| Session expired mid-scan | Refresh credentials and rerun |

## Safety notes

- AcquireKit only reads. The role denies every action that changes a resource.
- Reports can contain account IDs and resource names. Store them with the same care as the account itself.
- When finished, delete the CloudFormation stack in the acquired account to remove access.
- Limits: AWS only. The tool plans changes and does not make them.
