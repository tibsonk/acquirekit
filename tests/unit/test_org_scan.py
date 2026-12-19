"""Tests for the organization scan (moto only; no live AWS)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import boto3
import pytest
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


@mock_aws
def test_org_client_via_role_lists_members_with_assumed_credentials() -> None:
    from acquirekit.org_scan import org_client_via_role

    base = boto3.client("organizations", region_name="us-east-1")
    mgmt = base.create_organization(FeatureSet="ALL")["Organization"]["MasterAccountId"]
    base.create_account(AccountName="member", Email="m@example.com")
    client = org_client_via_role(f"arn:aws:iam::{mgmt}:role/AcquireKitReadOnlyRole", "x" * 20)
    assert len(list_member_accounts(client)) == 2


def _write_inventory(out: Path) -> int:
    out.mkdir(parents=True)
    (out / "inventory.json").write_text(json.dumps({"total_resources": 1}))
    return 0


def test_discover_org_two_hop_uses_org_role_only_to_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from acquirekit import cli, org_scan

    seen: dict[str, Any] = {}

    def fake_client(role_arn: str, external_id: str) -> Any:
        seen["org_role"] = role_arn
        seen["org_eid"] = external_id
        return object()

    def fake_invoke(sub: str, argv: list[str]) -> int:
        seen.setdefault("targets", []).append(argv[argv.index("--target-account") + 1])
        return _write_inventory(Path(argv[argv.index("--output-dir") + 1]))

    monkeypatch.setattr(org_scan, "org_client_via_role", fake_client)
    monkeypatch.setattr(
        org_scan,
        "list_member_accounts",
        lambda _c: [OrgAccount(account_id="111111111111"), OrgAccount(account_id="222222222222")],
    )
    monkeypatch.setattr(cli, "invoke", fake_invoke)
    monkeypatch.setenv("ACQUIREKIT_EXTERNAL_ID", "e" * 20)
    out = tmp_path / "o"
    code = cli.main(["discover-org", "--org-account", "999999999999", "--output-dir", str(out)])
    assert code == 0
    assert seen["org_role"] == "arn:aws:iam::999999999999:role/AcquireKitReadOnlyRole"
    assert seen["org_eid"] == "e" * 20
    assert seen["targets"] == ["111111111111", "222222222222"]


def test_discover_org_needs_an_external_id(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from acquirekit import cli

    monkeypatch.delenv("ACQUIREKIT_EXTERNAL_ID", raising=False)
    assert cli.main(["discover-org"]) == 2
    assert "external-id" in capsys.readouterr().err
