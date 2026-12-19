"""Tests for the organization scan (moto only; no live AWS)."""

from __future__ import annotations

import json
from pathlib import Path

import boto3
from moto import mock_aws

from acquirekit.org_scan import OrgAccount, list_member_accounts, scan_accounts


@mock_aws
def test_list_member_accounts_returns_active_only() -> None:
    org = boto3.client("organizations", region_name="us-east-1")
    org.create_organization(FeatureSet="ALL")
    org.create_account(AccountName="a", Email="a@example.com")
    accounts = list_member_accounts(org)
    assert len(accounts) == 2  # management account + the new one
    assert all(len(a.account_id) == 12 for a in accounts)


def test_scan_skips_failed_account_and_writes_index(tmp_path: Path) -> None:
    accounts = [
        OrgAccount(account_id="111111111111", name="ok"),
        OrgAccount(account_id="222222222222", name="denied"),
        OrgAccount(account_id="333333333333", name="boom"),
    ]
    seen: list[str] = []

    def scan(account_id: str, role_arn: str, out: Path) -> int:
        seen.append(role_arn)
        if account_id == "222222222222":
            return 1
        if account_id == "333333333333":
            raise RuntimeError("AccessDenied")
        out.mkdir(parents=True)
        (out / "inventory.json").write_text(json.dumps({"total_resources": 7}))
        return 0

    index = scan_accounts(accounts, scan, tmp_path)
    assert seen[0] == "arn:aws:iam::111111111111:role/AcquireKitReadOnlyRole"
    assert [a.status for a in index.accounts] == ["scanned", "failed", "failed"]
    assert index.accounts[0].total_resources == 7
    assert "RuntimeError" in (index.accounts[2].error or "")
    saved = json.loads((tmp_path / "index.json").read_text())
    assert len(saved["accounts"]) == 3
    assert "| 111111111111 |" in (tmp_path / "index.md").read_text()


def test_stackset_role_matches_customer_role() -> None:
    root = Path(__file__).resolve().parents[2] / "acquirekit" / "iam"
    main = (root / "acquired_role.yaml").read_text(encoding="utf-8")
    stack = (root / "stackset_role.yaml").read_text(encoding="utf-8")
    assert main[main.index("\nParameters:\n") :] == stack[stack.index("\nParameters:\n") :]
