"""Unified ``acquirekit`` command line.

Each module subcommand forwards its arguments unchanged to the module's own
CLI, so ``acquirekit assess --help`` shows that module's options. ``run``
chains all five modules, passing only file paths (the JSON schemas) between
them. Modules are imported lazily and never import each other.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from importlib import import_module
from pathlib import Path

_BASELINE = Path(__file__).resolve().parent / "baselines" / "security_baseline.json"

# subcommand -> (module, entry point, one-line help)
_MODULES: dict[str, tuple[str, str, str]] = {
    "discover": ("src.agent.tools.discovery", "cli_main", "Module 1: read-only account scan"),
    "assess": ("src.agent.tools.security", "main", "Module 2: security posture scorecard"),
    "conflicts": ("src.agent.tools.conflicts", "main", "Module 3: conflict detection"),
    "plan": ("src.agent.tools.merge_plan", "cli_main", "Module 4: merge plan (uses Bedrock)"),
    "track": ("src.agent.tools.tracker", "cli_main", "Module 5: remediation tracker"),
}

# Entry points that take an explicit argv; the others read sys.argv.
_TAKES_ARGV = frozenset({"discover", "conflicts"})


def _exit_code(code: object) -> int:
    if code is None:
        return 0
    return code if isinstance(code, int) else 1


def invoke(subcommand: str, argv: Sequence[str]) -> int:
    """Run one module CLI with ``argv`` and return its exit code.

    Some module entry points read ``sys.argv`` and call ``sys.exit``; both are
    handled here so callers can chain modules.
    """
    module_name, func_name, _ = _MODULES[subcommand]
    func: Callable[..., object] = getattr(import_module(module_name), func_name)
    saved = sys.argv
    sys.argv = [f"acquirekit {subcommand}", *argv]
    try:
        try:
            result = func(list(argv)) if subcommand in _TAKES_ARGV else func()
        except SystemExit as exc:
            return _exit_code(exc.code)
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
    p.add_argument("--external-id", help="Role ExternalId (needed without --inventory).")
    p.add_argument("--regions", nargs="*", default=None, help="Regions to scan.")
    p.add_argument("--no-cost", action="store_true", help="Skip Cost Explorer.")
    p.add_argument("--scan-profile", choices=["core", "full"], default="core")
    return p


def run_pipeline(argv: Sequence[str]) -> int:
    """Run the five modules in order; stop at the first failing step."""
    args = _build_run_parser().parse_args(argv)
    out = Path(args.output_dir)
    steps: list[tuple[str, list[str]]] = []

    if args.inventory:
        inventory = Path(args.inventory)
    else:
        if not (args.target_account and args.role_arn and args.external_id):
            print(
                "error: give --inventory, or --target-account, --role-arn and --external-id",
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
            args.external_id,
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
    steps.append(
        (
            "plan",
            [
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
    print(f"Done. Reports are in {out.resolve()}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="acquirekit",
        description="Read-only AWS M&A assessment. Pass --help after a subcommand for its options.",
    )
    sub = p.add_subparsers(dest="command", metavar="<command>")
    for name, (_, _, helptext) in _MODULES.items():
        sub.add_parser(name, help=helptext, add_help=False)
    sub.add_parser("run", help="Chain all modules end to end", add_help=False)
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
    command, rest = args_list[0], args_list[1:]
    if command in _MODULES:
        return invoke(command, rest)
    if command == "run":
        return run_pipeline(rest)
    if command == "demo":
        from src.demo import run_demo

        ns = parser.parse_args(args_list)
        return run_demo(Path(ns.output_dir))
    parser.error(f"unknown command {command!r}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
