"""Unified ``acquirekit`` command line.

Each module subcommand forwards its arguments unchanged to the module's own
CLI, so ``acquirekit assess --help`` shows that module's options. ``run``
chains all five modules, passing only file paths (the JSON schemas) between
them. Modules are imported lazily and never import each other.
"""

from __future__ import annotations

import argparse
import re
import secrets
import sys
from collections.abc import Callable, Sequence
from importlib import import_module
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from urllib.parse import quote

_BASELINE = Path(__file__).resolve().parent / "baselines" / "security_baseline.json"

# subcommand -> (module, entry point, one-line help)
_MODULES: dict[str, tuple[str, str, str]] = {
    "discover": (
        "acquirekit.agent.tools.discovery",
        "cli_main",
        "Module 1: read-only account scan",
    ),
    "assess": ("acquirekit.agent.tools.security", "main", "Module 2: security posture scorecard"),
    "conflicts": ("acquirekit.agent.tools.conflicts", "main", "Module 3: conflict detection"),
    "plan": (
        "acquirekit.agent.tools.merge_plan",
        "cli_main",
        "Module 4: merge plan (uses Bedrock)",
    ),
    "track": ("acquirekit.agent.tools.tracker", "cli_main", "Module 5: remediation tracker"),
    "landing-zone": (
        "acquirekit.agent.tools.landing_zone.cli",
        "main",
        "Landing-zone readiness: collect-org, collect-account, check",
    ),
    "runbook": (
        "acquirekit.agent.tools.runbook.cli",
        "main",
        "Management-account mapping and migration runbook (offline)",
    ),
}

# Entry points that take an explicit argv; the others read sys.argv.
_TAKES_ARGV = frozenset({"discover", "conflicts", "landing-zone", "runbook"})


# Bedrock call limits set inside the modules (merge_plan.py, security/).
_PLAN_MAX_OUTPUT_TOKENS = 16384
_ASSESS_MAX_OUTPUT_TOKENS = 8192
# shortcut: list prices for Claude Sonnet on Bedrock (USD per 1M tokens), hard-coded;
# check docs/COST.md sources and update when prices change.
_USD_PER_M_INPUT = 3.0
_USD_PER_M_OUTPUT = 15.0
_CE_USD_PER_REQUEST = 0.01
_CORE_SERVICES, _FULL_SERVICES = 13, 27
_DEFAULT_REGION_COUNT = 17  # rough count of enabled regions when --regions is not given


def get_version() -> str:
    """Installed package version, or the in-tree value when not installed."""
    try:
        return version("acquirekit")
    except PackageNotFoundError:
        from acquirekit import __version__

        return __version__


def _exit_code(code: object) -> int:
    if code is None:
        return 0
    return code if isinstance(code, int) else 1


def invoke(subcommand: str, argv: Sequence[str]) -> int:
    """Run one module CLI with ``argv`` and return its exit code.

    Some module entry points read ``sys.argv`` and call ``sys.exit``; both are
    handled here so callers can chain modules.
    """
    from acquirekit.agent.errors import OutputWriteError, RegionEnumerationError, STSAssumeRoleError

    module_name, func_name, _ = _MODULES[subcommand]
    func: Callable[..., object] = getattr(import_module(module_name), func_name)
    saved = sys.argv
    sys.argv = [f"acquirekit {subcommand}", *argv]
    try:
        try:
            result = func(list(argv)) if subcommand in _TAKES_ARGV else func()
        except SystemExit as exc:
            return _exit_code(exc.code)
        except (STSAssumeRoleError, RegionEnumerationError, OutputWriteError) as exc:
            # Live bug: a wrong ExternalId ended in a Python traceback.
            print(f"error: {exc}", file=sys.stderr)
            return 1
        return _exit_code(result)
    finally:
        sys.argv = saved


def _build_run_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="acquirekit run",
        description=(
            "Chain discover -> assess -> conflicts -> plan -> track. "
            "Give --inventory to reuse an existing inventory and skip discovery."
        ),
    )
    p.add_argument("--parent-inventory", required=True, help="Parent EnvironmentInventory JSON.")
    p.add_argument("--parent-account-id", required=True, help="12-digit parent account ID.")
    p.add_argument("--output-dir", default="./outputs", help="Where reports are written.")
    p.add_argument("--baseline", default=str(_BASELINE), help="Security baseline JSON.")
    p.add_argument("--inventory", help="Existing acquired inventory JSON (skips discovery).")
    p.add_argument("--target-account", help="Acquired account ID (needed without --inventory).")
    p.add_argument("--role-arn", help="AcquireKitReadOnlyRole ARN (needed without --inventory).")
    p.add_argument("--external-id", help="Role ExternalId. Prefer --external-id-file or env.")
    p.add_argument(
        "--external-id-file", help="File with the ExternalId (or set ACQUIREKIT_EXTERNAL_ID)."
    )
    p.add_argument("--org-snapshot", help="organization_snapshot.json (landing-zone collect-org).")
    p.add_argument("--account-state", help="account_state.json (landing-zone collect-account).")
    p.add_argument("--regions", nargs="*", default=None, help="Regions to scan.")
    p.add_argument("--no-cost", action="store_true", help="Skip Cost Explorer.")
    p.add_argument("--scan-profile", choices=["core", "full"], default="core")
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned API calls and a Bedrock token estimate, then exit. Calls nothing.",
    )
    p.add_argument(
        "--token-budget",
        type=int,
        default=None,
        metavar="N",
        help="Refuse to run if the worst-case Bedrock tokens (input + output) exceed N.",
    )
    return p


def _file_tokens(path: Path | None) -> int:
    """Rough token count of a file (about 4 characters per token); 0 if unreadable."""
    try:
        return path.stat().st_size // 4 if path else 0
    except OSError:
        return 0


def estimate_run(args: argparse.Namespace, out: Path) -> dict[str, float]:
    """Worst-case Bedrock tokens and cost for one ``run``. An estimate, not a bill.

    Input size is taken from the files on disk (about 4 characters per token).
    Output is the ``max_tokens`` limit each module sets. Real use is usually lower.
    """
    inv = Path(args.inventory) if args.inventory else out / "inventory.json"
    inv_t = _file_tokens(inv)
    # Assess sends the inventory; plan sends inventory + conflicts + scorecard.
    extra = _file_tokens(out / "conflict_report.json") + _file_tokens(out / "scorecard.json")
    tokens_in = inv_t + (inv_t + max(extra, inv_t // 2))
    tokens_out = _ASSESS_MAX_OUTPUT_TOKENS + _PLAN_MAX_OUTPUT_TOKENS
    ce_calls = 0 if args.no_cost or args.inventory else 1
    cost = (
        tokens_in * _USD_PER_M_INPUT / 1e6
        + tokens_out * _USD_PER_M_OUTPUT / 1e6
        + ce_calls * _CE_USD_PER_REQUEST
    )
    return {
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "ce_calls": ce_calls,
        "usd": round(cost, 2),
    }


def _print_dry_run(args: argparse.Namespace, est: dict[str, float]) -> None:
    services = _FULL_SERVICES if args.scan_profile == "full" else _CORE_SERVICES
    regions = len(args.regions) if args.regions else _DEFAULT_REGION_COUNT
    print("Dry run: nothing is called. Estimates only.")
    if args.inventory:
        print(f"  Discovery: skipped (reusing {args.inventory})")
    else:
        print("  STS: 1 AssumeRole, 1 GetCallerIdentity")
        print(
            f"  Discovery: about {services} services x {regions} region(s); "
            f"Describe/List/Get calls, several pages each (read-only)"
        )
        print(f"  Cost Explorer: {int(est['ce_calls'])} GetCostAndUsage call(s)")
    print("  Bedrock: 2 InvokeModel calls (assess, plan)")
    print(
        f"  Tokens, worst case: ~{int(est['tokens_in'])} in, up to {int(est['tokens_out'])} out; "
        f"about ${est['usd']:.2f}"
    )
    print("  See docs/COST.md for what this is based on.")


def _cost_summary_line(est: dict[str, float]) -> str:
    return (
        f"Cost summary (estimate): Bedrock up to ~{int(est['tokens_in'])} in / "
        f"{int(est['tokens_out'])} out tokens, Cost Explorer {int(est['ce_calls'])} call(s), "
        f"about ${est['usd']:.2f} in total. See docs/COST.md."
    )


def run_pipeline(argv: Sequence[str], show_cost: bool = True) -> int:
    """Run the five modules in order; stop at the first failing step."""
    args = _build_run_parser().parse_args(argv)
    out = Path(args.output_dir)
    steps: list[tuple[str, list[str]]] = []

    if args.dry_run or args.token_budget is not None:
        est = estimate_run(args, out)
        if args.dry_run:
            _print_dry_run(args, est)
            return 0
        if est["tokens_in"] + est["tokens_out"] > args.token_budget:
            print(
                f"error: worst-case Bedrock tokens ~{int(est['tokens_in'] + est['tokens_out'])} "
                f"exceed --token-budget {args.token_budget}; nothing was run",
                file=sys.stderr,
            )
            return 2

    if args.inventory:
        inventory = Path(args.inventory)
    else:
        from acquirekit.agent.external_id import ExternalIdLookupError, read_local_external_id

        try:
            external_id = read_local_external_id(args.external_id, args.external_id_file)
        except ExternalIdLookupError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if not (args.target_account and args.role_arn and external_id):
            print(
                "error: give --inventory, or --target-account, --role-arn and an ExternalId "
                "(--external-id-file, ACQUIREKIT_EXTERNAL_ID or --external-id)",
                file=sys.stderr,
            )
            return 2
        inventory = out / "inventory.json"
        discover = [
            "--target-account",
            args.target_account,
            "--role-arn",
            args.role_arn,
            "--external-id",
            external_id,
            "--output-dir",
            str(out),
            "--scan-profile",
            args.scan_profile,
        ]
        if args.regions:
            discover += ["--regions", *args.regions]
        if args.no_cost:
            discover.append("--no-cost")
        steps.append(("discover", discover))

    out_s = str(out)
    steps.append(
        ("assess", ["--inventory", str(inventory), "--baseline", args.baseline, "-o", out_s])
    )
    steps.append(
        ("conflicts", ["--acquired", str(inventory), "--parent", args.parent_inventory,
                       "--output-dir", out_s])
    )  # fmt: skip
    plan_extra: list[str] = []
    if args.org_snapshot and args.account_state:
        steps.append(
            (
                "landing-zone",
                ["check", "--inventory", str(inventory), "--org-snapshot", args.org_snapshot,
                 "--account-state", args.account_state, "--output-dir", out_s],
            )
        )  # fmt: skip
        plan_extra = ["--landing-zone", str(out / "landing_zone_report.json")]
        steps.append(
            (
                "runbook",
                ["--inventory", str(inventory), "--org-snapshot", args.org_snapshot,
                 "--account-state", args.account_state,
                 "--landing-zone", str(out / "landing_zone_report.json"),
                 "--parent-inventory", args.parent_inventory, "--output-dir", out_s],
            )
        )  # fmt: skip
    steps.append(
        (
            "plan",
            [
                *plan_extra,
                "--inventory",
                str(inventory),
                "--conflicts",
                str(out / "conflict_report.json"),
                "--scorecard",
                str(out / "scorecard.json"),
                "--parent-account-id",
                args.parent_account_id,
                "--output-dir",
                out_s,
            ],
        )
    )
    steps.append(("track", ["--plan", str(out / "merge_plan.json"), "--output-dir", out_s]))

    for name, step_argv in steps:
        print(f"==> acquirekit {name}", flush=True)
        code = invoke(name, step_argv)
        if code != 0:
            print(f"error: '{name}' failed with exit code {code}", file=sys.stderr)
            return code
    try:
        from acquirekit.report import build_report

        print(f"Combined report: {build_report(out)}")
    except Exception as exc:  # the five module reports are already written
        print(f"warning: combined report not written: {exc}", file=sys.stderr)
    if show_cost:
        print(_cost_summary_line(estimate_run(args, out)))
    print(f"Done. Reports are in {out.resolve()}")
    return 0


def report_command(argv: Sequence[str]) -> int:
    """``acquirekit report``: one HTML file from the module outputs."""
    p = argparse.ArgumentParser(prog="acquirekit report", description=report_command.__doc__)
    p.add_argument("--input-dir", default="./outputs", help="Folder with the module JSON files.")
    p.add_argument("--output", help="HTML file to write (default: <input-dir>/report.html).")
    ns = p.parse_args(argv)
    from acquirekit.report import build_report

    try:
        path = build_report(Path(ns.input_dir), Path(ns.output) if ns.output else None)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote {path}")
    return 0


def discover_org_command(argv: Sequence[str]) -> int:
    """``acquirekit discover-org``: scan every member account of an organization.

    One-hop mode (default): your credentials call ``organizations:ListAccounts``.
    Two-hop mode (``--org-account``): first assume ``AcquireKitReadOnlyRole`` in the
    acquired organization's management (or delegated administrator) account to list
    the members, then assume the role in each member from your own credentials.
    """
    p = argparse.ArgumentParser(
        prog="acquirekit discover-org", description=discover_org_command.__doc__
    )
    p.add_argument("--external-id", help="ExternalId of the role in every member account.")
    p.add_argument(
        "--external-id-file", help="File with the ExternalId (or ACQUIREKIT_EXTERNAL_ID)."
    )
    p.add_argument("--role-name", default="AcquireKitReadOnlyRole")
    p.add_argument("--output-dir", default="./org-outputs")
    p.add_argument(
        "--org-account",
        metavar="ACCOUNT_ID",
        help="Two-hop mode: the acquired organization's management or delegated administrator "
        "account. Its role is assumed only to list the members.",
    )
    p.add_argument(
        "--org-external-id-file",
        help="ExternalId file for the role in --org-account (default: same as the members).",
    )
    p.add_argument(
        "--exclude", nargs="*", default=[], metavar="ACCOUNT_ID", help="Accounts to skip."
    )
    p.add_argument("--regions", nargs="*", default=None)
    p.add_argument("--no-cost", action="store_true")
    p.add_argument("--scan-profile", choices=["core", "full"], default="core")
    ns = p.parse_args(argv)

    import boto3

    from acquirekit.agent.external_id import ExternalIdLookupError, read_local_external_id
    from acquirekit.org_scan import list_member_accounts, org_client_via_role, scan_accounts

    try:
        external_id = read_local_external_id(ns.external_id, ns.external_id_file)
        org_external_id = (
            read_local_external_id(None, ns.org_external_id_file)
            if ns.org_external_id_file
            else external_id
        )
    except ExternalIdLookupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not external_id:
        print(
            "error: give --external-id-file, set ACQUIREKIT_EXTERNAL_ID, or use --external-id",
            file=sys.stderr,
        )
        return 2

    if ns.org_account:
        if not re.fullmatch(r"\d{12}", ns.org_account) or not org_external_id:
            print("error: --org-account must be 12 digits and needs an ExternalId", file=sys.stderr)
            return 2
        org_client = org_client_via_role(
            f"arn:aws:iam::{ns.org_account}:role/{ns.role_name}", org_external_id
        )
    else:
        org_client = boto3.client("organizations")
    accounts = [a for a in list_member_accounts(org_client) if a.account_id not in ns.exclude]

    def scan(account_id: str, role_arn: str, out: Path) -> int:
        args = [
            "--target-account", account_id, "--role-arn", role_arn,
            "--external-id", external_id, "--output-dir", str(out),
            "--scan-profile", ns.scan_profile,
        ]  # fmt: skip
        if ns.regions:
            args += ["--regions", *ns.regions]
        if ns.no_cost:
            args.append("--no-cost")
        return invoke("discover", args)

    index = scan_accounts(accounts, scan, Path(ns.output_dir), ns.role_name)
    print(f"Scanned {len(index.accounts) - index.failed} of {len(index.accounts)} accounts.")
    print(f"Index: {Path(ns.output_dir).resolve() / 'index.md'}")
    return 0 if index.failed == 0 else 1


def build_role_link(
    template_url: str,
    parent_account: str,
    discovery_role_arn: str | None = None,
    region: str = "us-east-1",
    external_id: str | None = None,
    tracker_role_arn: str | None = None,
    operator_role_arn: str | None = None,
    landing_zone_role_arn: str | None = None,
) -> str:
    """Build a CloudFormation quick-create URL for the read-only role."""
    if not template_url.startswith("https://"):
        raise ValueError("--template-url must start with https://")
    if not re.fullmatch(r"\d{12}", parent_account):
        raise ValueError("--parent-account must be 12 digits")
    if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", region):
        raise ValueError("--region looks wrong")
    role = discovery_role_arn or f"arn:aws:iam::{parent_account}:role/AcquireKitDiscoveryRole"
    roles = [r for r in (operator_role_arn, role, tracker_role_arn, landing_zone_role_arn) if r]
    params = {"ParentAccountId": parent_account, "TrustedRoleArns": ",".join(roles)}
    if external_id:
        params["ExternalId"] = external_id
    query = "&".join(
        [
            f"templateURL={quote(template_url, safe='')}",
            "stackName=AcquireKitReadOnlyRole",
            *(f"param_{k}={quote(v, safe='')}" for k, v in params.items()),
        ]
    )
    return (
        f"https://{region}.console.aws.amazon.com/cloudformation/home?region={region}"
        f"#/stacks/quickcreate?{query}"
    )


def role_link_command(argv: Sequence[str]) -> int:
    """``acquirekit role-link``: print a one-click "create stack" link for the customer."""
    p = argparse.ArgumentParser(prog="acquirekit role-link", description=role_link_command.__doc__)
    p.add_argument(
        "--template-url", required=True, help="https URL of acquired_role.yaml in YOUR S3 bucket."
    )
    p.add_argument("--parent-account", required=True, help="12-digit parent account ID.")
    p.add_argument(
        "--discovery-role-arn", help="Default: AcquireKitDiscoveryRole in the parent account."
    )
    p.add_argument(
        "--tracker-role-arn",
        help="Optional: AcquireKitTrackerRole in the parent account, to let the tracker assume the role.",
    )
    p.add_argument(
        "--landing-zone-role-arn",
        help="Optional: AcquireKitLandingZoneRole in the parent account, for the landing-zone check.",
    )
    p.add_argument(
        "--operator-role-arn",
        help="Optional: the parent-account role you run the CLI as, so it may assume the role too.",
    )
    p.add_argument("--region", default="us-east-1")
    p.add_argument(
        "--external-id",
        help="Prefill the ExternalId. Not advised: the secret then sits in the link.",
    )
    ns = p.parse_args(argv)
    try:
        url = build_role_link(
            ns.template_url,
            ns.parent_account,
            ns.discovery_role_arn,
            ns.region,
            ns.external_id,
            ns.tracker_role_arn,
            ns.operator_role_arn,
            ns.landing_zone_role_arn,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if ns.external_id:
        print(
            "warning: this link contains the ExternalId. Share it only over a private channel.",
            file=sys.stderr,
        )
    print(url)
    return 0


def gen_external_id_command(argv: Sequence[str]) -> int:
    """``acquirekit gen-external-id``: print a random ExternalId."""
    p = argparse.ArgumentParser(
        prog="acquirekit gen-external-id", description=gen_external_id_command.__doc__
    )
    p.add_argument("--length", type=int, default=43, help="Characters, 32 to 128 (default 43).")
    ns = p.parse_args(argv)
    if not 32 <= ns.length <= 128:
        print("error: --length must be between 32 and 128", file=sys.stderr)
        return 2
    # token_urlsafe uses A-Z a-z 0-9 - _ , all valid in an ExternalId.
    print(secrets.token_urlsafe(ns.length)[: ns.length])
    return 0


def agent_command(argv: Sequence[str]) -> int:
    """``acquirekit agent``: talk to the AgentCore agent, deployed or local."""
    import os

    p = argparse.ArgumentParser(prog="acquirekit agent", description=agent_command.__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    inv = sub.add_parser("invoke", help="Send a prompt to the deployed AgentCore Runtime")
    inv.add_argument("--prompt", required=True, help="What to ask the agent.")
    inv.add_argument(
        "--runtime-arn",
        default=os.environ.get("ACQUIREKIT_AGENT_RUNTIME_ARN"),
        help="Runtime ARN (default: $ACQUIREKIT_AGENT_RUNTIME_ARN; the AgentRuntimeArn stack output).",
    )
    inv.add_argument("--region", help="Default: $ACQUIREKIT_REGION or $AWS_REGION.")
    inv.add_argument("--session-id", help="At least 33 characters. Reuse to continue a chat.")
    loc = sub.add_parser("local", help="Run the agent flow offline on the bundled sample data")
    loc.add_argument("--prompt", default="Assess the sample acquired account.")
    loc.add_argument("--output-dir", default="./agent-local-output", help="Default: %(default)s")
    ns = p.parse_args(argv)
    if ns.action == "local":
        from acquirekit.agent.runtime.local import run_local

        print(run_local(ns.prompt, Path(ns.output_dir)))
        return 0
    from acquirekit.agent.bedrock_config import BedrockConfigError, resolve_region
    from acquirekit.agent.runtime.client import invoke_runtime

    if not ns.runtime_arn:
        print("error: set --runtime-arn or ACQUIREKIT_AGENT_RUNTIME_ARN", file=sys.stderr)
        return 2
    try:
        region = resolve_region(ns.region)
        print(invoke_runtime(ns.runtime_arn, ns.prompt, region=region, session_id=ns.session_id))
    except (ValueError, BedrockConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="acquirekit",
        description="Read-only AWS M&A assessment. Pass --help after a subcommand for its options.",
    )
    p.add_argument("--version", action="version", version=f"acquirekit {get_version()}")
    sub = p.add_subparsers(dest="command", metavar="<command>")
    for name, (_, _, helptext) in _MODULES.items():
        sub.add_parser(name, help=helptext, add_help=False)
    sub.add_parser("run", help="Chain all modules end to end", add_help=False)
    sub.add_parser("report", help="Combine module outputs into one HTML file", add_help=False)
    sub.add_parser("discover-org", help="Scan all accounts of an AWS Organization", add_help=False)
    sub.add_parser("role-link", help="Build a CloudFormation quick-create link", add_help=False)
    sub.add_parser("gen-external-id", help="Print a random ExternalId", add_help=False)
    sub.add_parser("agent", help="Invoke the AgentCore agent, or run it offline", add_help=False)
    demo = sub.add_parser("demo", help="Run everything offline on bundled sample data")
    demo.add_argument("--output-dir", default="./demo-output", help="Default: ./demo-output")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``acquirekit`` console script."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    if not args_list or args_list[0] in ("-h", "--help"):
        parser.print_help()
        return 0
    if args_list[0] == "--version":
        print(f"acquirekit {get_version()}")
        return 0
    command, rest = args_list[0], args_list[1:]
    if command in _MODULES:
        return invoke(command, rest)
    if command == "run":
        return run_pipeline(rest)
    extra = {
        "report": report_command,
        "discover-org": discover_org_command,
        "role-link": role_link_command,
        "gen-external-id": gen_external_id_command,
        "agent": agent_command,
    }
    if command in extra:
        return extra[command](rest)
    if command == "demo":
        from acquirekit.demo import run_demo

        ns = parser.parse_args(args_list)
        return run_demo(Path(ns.output_dir))
    parser.error(f"unknown command {command!r}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
