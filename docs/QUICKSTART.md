# Quickstart

From install to your first report in about 10 minutes. Part 1 needs no AWS account.

## Part 1: offline demo (about 3 minutes)

You need Python 3.11 or newer (tested on 3.11 to 3.15) and git.

```bash
git clone https://github.com/tibsonk/acquirekit.git
cd acquirekit
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,deploy]"
acquirekit demo
```

Use `.[dev,deploy]` if you plan to run `make check` (the CDK tests need the `deploy` extra).
The demo works from any directory once installed; reports go to `./demo-output/` in the directory you run it from.

`make demo` does the same. Reports appear in `./demo-output/`. Open `merge_plan.md` first.

| File | What it is |
|------|------------|
| `inventory.md` / `.json` | Sample acquired-account inventory |
| `scorecard.md` / `.json` | Security gaps against the baseline |
| `conflict_report.md` / `.json` | CIDR overlaps, naming collisions, IAM contradictions |
| `merge_plan.md` / `.json` | Phased roadmap (plus `.mmd` and `.dot` graphs) |
| `tracker_status.md` / `.json` | Remediation progress |

The demo uses fictional sample data and makes no AWS calls. It skips Module 1 (that needs a
real account) and replaces both Bedrock calls with canned answers. Modules 2 to 5 are the real code.
To preview output without installing, see `examples/sample-output/` in the repository.

## Part 2: your own accounts (about 7 minutes plus Bedrock setup)

AcquireKit only reads. It never changes the acquired account.

### What you need

- An AWS CLI profile for the parent (assessing) account.
- Amazon Bedrock model access for Claude Sonnet in that account (needed by `assess` and `plan`).
- Permission to deploy a CloudFormation stack in the acquired account.

### 1. Deploy the read-only role in the acquired account

Pick a long random ExternalId (at least 16 characters) and keep it secret.

```bash
export PARENT_ACCOUNT_ID=111111111111
export OPERATOR_ROLE_ARN=arn:aws:iam::111111111111:role/MyOperatorRole   # the role you run the CLI as
export DISCOVERY_ROLE_ARN=""   # set to the AcquireKitDiscoveryRole ARN to use the deployed agent
export TRACKER_ROLE_ARN=""
export EXTERNAL_ID="$(openssl rand -hex 16)"
# Run with credentials for the ACQUIRED account:
deploy/scripts/setup_cross_account_role.sh
```

The script prints the role ARN. The template is `acquirekit/iam/acquired_role.yaml`. Read it before you deploy.
The role trusts a list of principals in the parent account: `OPERATOR_ROLE_ARN` (your CLI role),
`DISCOVERY_ROLE_ARN` and `TRACKER_ROLE_ARN` (the deployed agent's Lambda roles). Each one you set must exist.
The script joins them into the template parameter `TrustedRoleArns`.
Put the ExternalId in `ACQUIREKIT_EXTERNAL_ID` or a file read with `--external-id-file`, not in
`--external-id`: a flag value shows in the process list and in shell history.

### 2. Scan the acquired account

Run with parent-account credentials. Set `ACQUIREKIT_REGION` if you do not use `us-east-1`
(see `.env.example`). The commands below read the ExternalId from the environment:

```bash
export ACQUIREKIT_EXTERNAL_ID="$EXTERNAL_ID"
```

```bash
acquirekit discover \
  --target-account 222222222222 \
  --role-arn arn:aws:iam::222222222222:role/AcquireKitReadOnlyRole \
  --output-dir ./outputs
```

### 3. Scan the parent account the same way

Deploy the role there too and run `discover` with `--output-dir ./parent-outputs`. This gives the
parent inventory that conflict detection compares against.

### 4. Run the rest

```bash
acquirekit run \
  --inventory ./outputs/inventory.json \
  --parent-inventory ./parent-outputs/inventory.json \
  --parent-account-id 111111111111 \
  --output-dir ./outputs
```

Or do it all at once, scan included:

```bash
acquirekit run --target-account 222222222222 \
  --role-arn arn:aws:iam::222222222222:role/AcquireKitReadOnlyRole \
  --parent-inventory ./parent-outputs/inventory.json \
  --parent-account-id 111111111111
```

Each step is also its own command: `acquirekit assess`, `conflicts`, `plan`, `track`.
Add `--help` to any of them.

`run` also writes `report.html`, one self-contained page with every report (no network needed,
prints cleanly). Rebuild it any time with `acquirekit report --input-dir ./outputs`.

### Check cost first

```bash
acquirekit run --dry-run --target-account 222222222222 --parent-inventory p.json \
  --parent-account-id 111111111111
```

This calls nothing. It prints the planned API calls and a worst-case Bedrock token estimate.
Add `--token-budget 50000` to a real run to refuse it when the worst case is over that number.
`run` ends with a cost summary line. See [COST.md](COST.md).

### Many accounts (AWS Organizations)

Deploy `acquirekit/iam/stackset_role.yaml` as a StackSet to the member accounts, with the same
ExternalId everywhere and your parent operator role in `TrustedRoleArns`. Deploy
`acquired_role.yaml` in the acquired management account too, so you can list the members from the parent:

```bash
acquirekit discover-org --org-account <ACQUIRED_MANAGEMENT_ACCOUNT_ID> --output-dir ./org-outputs
```

Two hops: your role assumes `AcquireKitReadOnlyRole` in the management account only to call
`organizations:ListAccounts`, then assumes the role in each member. Without `--org-account` the
command lists the accounts with your own credentials, which must then be a role inside the acquired
Organization's management (or delegated administrator) account.

You get one inventory per account in `./org-outputs/<account-id>/` and an `index.md`.
An account that fails (no role, wrong ExternalId) is logged and skipped. Use `--exclude` to
leave accounts out.

### Can the account join your Organization or Control Tower?

```bash
acquirekit landing-zone collect-org --output-dir ./outputs      # parent management account credentials
acquirekit landing-zone collect-account --target-account 222222222222 \
  --role-arn arn:aws:iam::222222222222:role/AcquireKitReadOnlyRole \
  --inventory ./outputs/inventory.json --output-dir ./outputs
acquirekit landing-zone check --inventory ./outputs/inventory.json \
  --org-snapshot ./outputs/organization_snapshot.json \
  --account-state ./outputs/account_state.json --output-dir ./outputs
```

The report lists findings with a severity and a fix, and a suggested target OU. Give
`--org-snapshot` and `--account-state` to `acquirekit run` to put it in the merge plan and in
`report.html`. Details: [Landing-zone check](architecture/landing-zone.md).

### Helpers

| Command | What it does |
|---------|--------------|
| `acquirekit gen-external-id` | Prints a random ExternalId (43 characters by default) |
| `acquirekit role-link` | Builds a one-click CloudFormation "create stack" link for the customer |
| `acquirekit --version` | Prints the installed version |

## Part 3: deploy the agent with no local tools

The CLI in Part 2 needs no deployment. To run the AgentCore agent and the Lambda tools in the
parent account, use AWS CloudShell: a browser tab, nothing installed on your computer, no Docker.

1. Sign in to the **parent** account in the Region you want and open CloudShell.
2. CloudShell's default `python3` is 3.9, and AcquireKit needs 3.11 or newer. Install 3.12 first:

```bash
sudo dnf install -y python3.12
```

3. Run:

```bash
git clone https://github.com/tibsonk/acquirekit.git && cd acquirekit
export ACQUIREKIT_ACQUIRED_ACCOUNT_IDS=222222222222
deploy/scripts/deploy_cloudshell.sh --check   # checks Python, Node.js, disk, credentials; changes nothing
deploy/scripts/deploy_cloudshell.sh           # venv, pip install, CDK bootstrap if needed, deploy
```

CloudShell keeps 1 GB in your home folder and the script needs about 850 MB free. If the check
reports too little space, add `--clean` (it deletes `deploy/cdk/cdk.out`, `deploy/cdk/.agent-package`
and the pip cache; the next deploy rebuilds them).

The agent is built as a zip with pip (arm64 wheels) and uploaded by CDK. The script prints a plain
error if something is missing. On your own machine the same deploy is `deploy/scripts/deploy_agent.sh`
(Python 3.11+ and Node.js; Docker only with `ACQUIREKIT_AGENT_RUNTIME_MODE=container`).
Details: [Deployment agent guide](DEPLOYMENT_AGENT_GUIDE.md). Test scenarios: [Live test plan](LIVE_TEST_PLAN.md).

## Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| `AccessDenied` on AssumeRole | Wrong ExternalId, wrong role ARN, or your caller is not the trusted principal |
| `AccessDenied` on `bedrock:InvokeModel` | Model access is not enabled in the region, or the caller lacks Bedrock permission |
| `assess` reports no AI findings | Bedrock failed. The scorecard still has the rule-based findings and a warning |
| `acquirekit: command not found` | Activate the virtualenv, or run `python -m acquirekit.cli` from the repo root |
| Python version error | AcquireKit needs Python 3.11 or newer |

## Next steps

- [SETUP.md](SETUP.md) for the full setup and prerequisite checks
- [ARCHITECTURE.md](ARCHITECTURE.md) for design and the IAM trust model
- `CONTRIBUTING.md` in the repository root to help improve the project
