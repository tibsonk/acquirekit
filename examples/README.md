# Sample output

`sample-output/` holds the reports written by the offline demo, so you can see
what AcquireKit produces before installing it.

Start with these files:

- `merge_plan.md`: phased integration roadmap
- `conflict_report.md`: CIDR overlaps, naming collisions, IAM contradictions
- `scorecard.md`: security posture gaps against the baseline
- `inventory.md`: what the scan found
- `tracker_status.md`: remediation progress
- `account_mapping.md`: what the parent organization does to the account (target OU, SCPs, controls, shared jobs, address ranges, Identity Center)
- `runbook.md`: the ordered migration runbook (commands, checks, rollbacks). `runbook.sh` only prints it

The data is fictional. Account IDs are placeholders. The merge plan is a canned
stand-in for the Claude-generated plan, not real model output.

Regenerate with `make demo`, then copy `demo-output/` here.
