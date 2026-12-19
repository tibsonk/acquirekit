"""Scan every member account of an AWS Organization (read-only).

Lists the active member accounts with ``organizations:ListAccounts``, then
runs one discovery per account through a caller-supplied ``scan`` function.
A failure in one account is logged and recorded in the index; the scan goes on.

This file does not import any module under ``acquirekit/agent/tools``. The CLI passes
in the function that runs Module 1, so modules stay independent.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

DEFAULT_ROLE_NAME = "AcquireKitReadOnlyRole"


class OrgAccount(BaseModel):
    """One member account from ``organizations:ListAccounts``."""

    account_id: str
    name: str = ""
    status: str = "ACTIVE"


class OrgScanEntry(BaseModel):
    """Result for one account in the index."""

    account_id: str
    name: str = ""
    status: Literal["scanned", "failed"]
    inventory_path: str | None = None
    total_resources: int | None = None
    error: str | None = None


class OrgScanIndex(BaseModel):
    """Index of an organization scan (written as ``index.json``)."""

    schema_version: str = "1.0"
    generated_at: str
    accounts: list[OrgScanEntry] = Field(default_factory=list)

    @property
    def failed(self) -> int:
        return sum(1 for a in self.accounts if a.status == "failed")


# scan(account_id, role_arn, account_output_dir) -> exit code (0 = success)
ScanFn = Callable[[str, str, Path], int]


def list_member_accounts(org_client: Any) -> list[OrgAccount]:
    """Return ACTIVE accounts. Suspended and closed accounts are skipped."""
    accounts: list[OrgAccount] = []
    for page in org_client.get_paginator("list_accounts").paginate():
        for acct in page.get("Accounts", []):
            if acct.get("Status") == "ACTIVE":
                accounts.append(
                    OrgAccount(account_id=acct["Id"], name=acct.get("Name", ""), status="ACTIVE")
                )
    return accounts


def org_client_via_role(role_arn: str, external_id: str) -> Any:
    """Return an Organizations client that uses the read-only role in the acquired
    organization's management (or delegated administrator) account.

    Two-hop scan, hop 1: these credentials only list the members. Hop 2 (the scan of
    each member) uses the caller's own credentials, so the member role must trust
    the caller, as in one-hop mode.
    """
    from acquirekit.agent.session import SessionManager

    session = SessionManager()
    session.assume(role_arn, external_id, session_name="AcquireKitOrgList")
    return session.client("organizations", region="us-east-1")


def scan_accounts(
    accounts: Iterable[OrgAccount],
    scan: ScanFn,
    output_dir: Path,
    role_name: str = DEFAULT_ROLE_NAME,
) -> OrgScanIndex:
    """Run ``scan`` for each account; write ``index.json`` and ``index.md``."""
    output_dir.mkdir(parents=True, exist_ok=True)
    entries: list[OrgScanEntry] = []
    for acct in accounts:
        role_arn = f"arn:aws:iam::{acct.account_id}:role/{role_name}"
        acct_dir = output_dir / acct.account_id
        entry = OrgScanEntry(account_id=acct.account_id, name=acct.name, status="failed")
        try:
            code = scan(acct.account_id, role_arn, acct_dir)
            inv = acct_dir / "inventory.json"
            if code != 0 or not inv.exists():
                entry.error = f"discovery exited with code {code}"
            else:
                entry.status = "scanned"
                entry.inventory_path = f"{acct.account_id}/inventory.json"
                entry.total_resources = int(
                    json.loads(inv.read_text(encoding="utf-8")).get("total_resources", 0)
                )
        except Exception as exc:  # one account must never stop the scan
            entry.error = f"{type(exc).__name__}: {exc}"
        if entry.status == "failed":
            logger.warning("Skipping account %s: %s", acct.account_id, entry.error)
        entries.append(entry)

    index = OrgScanIndex(generated_at=datetime.now(UTC).isoformat(), accounts=entries)
    (output_dir / "index.json").write_text(index.model_dump_json(indent=2), encoding="utf-8")
    (output_dir / "index.md").write_text(_render_index(index), encoding="utf-8")
    return index


def _render_index(index: OrgScanIndex) -> str:
    lines = [
        "# Organization scan index",
        "",
        f"Generated {index.generated_at}. "
        f"{len(index.accounts) - index.failed} scanned, {index.failed} failed.",
        "",
        "| Account | Name | Status | Resources | Inventory / error |",
        "|---------|------|--------|-----------|-------------------|",
    ]
    for a in index.accounts:
        detail = a.inventory_path or (a.error or "").replace("|", "/")
        res = "" if a.total_resources is None else str(a.total_resources)
        lines.append(f"| {a.account_id} | {a.name} | {a.status} | {res} | {detail} |")
    return "\n".join(lines) + "\n"
