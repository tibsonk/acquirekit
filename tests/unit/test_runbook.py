"""Management-account mapping and migration runbook: schema, golden output, properties."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from acquirekit.agent.tools.runbook.cli import generate, main, write_outputs
from acquirekit.agent.tools.runbook.mapping import free_block
from acquirekit.outputs.schemas.account_mapping_schema import AccountMapping, OwnerRole
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory, Severity
from acquirekit.outputs.schemas.landing_zone_schema import (
    AcquiredAccountState,
    LandingZoneReport,
    OrganizationSnapshot,
)
from acquirekit.outputs.schemas.runbook_schema import (
    Reversibility,
    RunAs,
    Runbook,
    RunbookStep,
    StepCheck,
    StepRollback,
)

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "runbook"
NOW = datetime(2026, 1, 1, tzinfo=UTC)
ACQ = "222222222222"
MGMT = "111111111111"


def _load(model: type[Any], name: str) -> Any:
    return model.model_validate_json((FIX / name).read_text(encoding="utf-8"))


@pytest.fixture()
def data() -> dict[str, Any]:
    return {
        "inv": _load(EnvironmentInventory, "inventory.json"),
        "parent": _load(EnvironmentInventory, "parent_inventory.json"),
        "snap": _load(OrganizationSnapshot, "organization_snapshot.json"),
        "state": _load(AcquiredAccountState, "account_state.json"),
        "report": _load(LandingZoneReport, "landing_zone_report.json"),
    }


def _gen(d: dict[str, Any]) -> tuple[AccountMapping, Runbook]:
    mapping, rb = generate(d["inv"], d["snap"], d["state"], d["report"], d["parent"])
    return (
        mapping.model_copy(update={"generated_at": NOW}),
        rb.model_copy(update={"generated_at": NOW}),
    )


# ------------------------------------------------------------------ golden


def test_golden_output(data: dict[str, Any], tmp_path: Path) -> None:
    """Output for the sanitized fixtures equals the saved files.

    Refresh them after an intended change with ``UPDATE_GOLDEN=1 pytest tests/unit/test_runbook.py``.
    """
    mapping, rb = _gen(data)
    write_outputs(mapping, rb, tmp_path)
    golden = FIX / "expected"
    if os.environ.get("UPDATE_GOLDEN"):
        golden.mkdir(exist_ok=True)
        for f in tmp_path.iterdir():
            shutil.copy(f, golden / f.name)
    for f in sorted(golden.iterdir()):
        assert (tmp_path / f.name).read_text(encoding="utf-8") == f.read_text(encoding="utf-8"), (
            f.name
        )


def test_golden_json_round_trips() -> None:
    text = (FIX / "expected" / "runbook.json").read_text(encoding="utf-8")
    assert Runbook.model_validate_json(text).model_dump_json(indent=2) == text
    text = (FIX / "expected" / "account_mapping.json").read_text(encoding="utf-8")
    assert AccountMapping.model_validate_json(text).model_dump_json(indent=2) == text


# ------------------------------------------------------------------ what the runbook must say


def test_every_step_has_check_and_rollback(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    assert len(rb.steps) > 30
    for s in rb.steps:
        assert s.check.expect and (s.check.commands or "console" in s.check.expect.lower())
        assert s.rollback.note
        assert s.commands or s.console_path
        assert s.run_as.role in OwnerRole


def test_commands_name_the_target_ou_and_accounts(data: dict[str, Any]) -> None:
    mapping, rb = _gen(data)
    assert mapping.target_ou.create and mapping.target_ou.path == "Root/Acquisitions"
    text = "\n".join(c for s in rb.steps for c in s.commands)
    assert "create-organizational-unit --parent-id r-ex01 --name Acquisitions" in text
    assert f"invite-account-to-organization --target Id={ACQ},Type=ACCOUNT" in text
    assert (
        f"move-account --account-id {ACQ} --source-parent-id r-ex01 --destination-parent-id $TARGET_OU_ID"
        in text
    )
    assert (
        f"arn:aws:iam::{MGMT}:root" in text
    )  # AWSControlTowerExecution trusts the management account


def test_planted_cidr_overlap_gets_a_re_ip_step(data: dict[str, Any]) -> None:
    mapping, rb = _gen(data)
    overlapping = [c for c in mapping.cidr if c.overlaps and not c.is_default]
    assert {c.cidr for c in overlapping} == {"10.0.0.0/16", "10.0.5.0/24"}
    assert all(c.severity is Severity.CRITICAL and c.proposed_cidr for c in overlapping)
    titles = [s.title for s in rb.steps if s.phase_id == "P08"]
    assert any("Build a replacement for vpc-0aaa0000000000001 on 10.1.0.0/16" in t for t in titles)
    create = next(
        c for s in rb.steps for c in s.commands if "create-vpc --cidr-block 10.1.0.0/16" in c
    )
    assert "--region us-east-1" in create
    # The attachment uses the new VPC, never the overlapping one.
    attach = [
        c for s in rb.steps for c in s.commands if "create-transit-gateway-vpc-attachment" in c
    ]
    assert any("--vpc-id $NEW_VPC_1" in c for c in attach)
    assert not any("--vpc-id vpc-0aaa0000000000001" in c for c in attach)


def test_default_vpcs_are_not_re_addressed(data: dict[str, Any]) -> None:
    mapping, _ = _gen(data)
    default = [c for c in mapping.cidr if c.is_default]
    assert (
        len(default) == 1
        and default[0].severity is Severity.LOW
        and default[0].proposed_cidr is None
    )


def test_scp_impacts_name_what_breaks(data: dict[str, Any]) -> None:
    mapping, _ = _gen(data)
    kinds = {i.kind: i for i in mapping.scp_impacts}
    assert kinds["service_denied"].denied == ["redshift"]
    assert kinds["service_denied"].affected[0].resource_type == "AWS::Redshift::Cluster"
    assert kinds["region_restricted"].denied == ["eu-west-1", "sa-east-1"]
    assert kinds["actions_denied"].severity is Severity.MEDIUM
    assert {p.name for p in mapping.scps_on_path} == {
        "FullAWSAccess",
        "ApprovedRegionsOnly",
        "DenyRedshiftAndIamUsers",
    }


def test_shared_jobs_and_identity(data: dict[str, Any]) -> None:
    mapping, _ = _gen(data)
    jobs = {j.job: j for j in mapping.shared_jobs}
    assert jobs["log_archive"].parent_account_id == "555555555555"
    assert jobs["audit_security"].parent_account_id == "333333333333"
    assert jobs["network"].parent_account_id == "666666666666"
    assert jobs["identity_center"].parent_account_id == MGMT
    ident = {i.source_names[0]: i for i in mapping.identity if i.source_kind != "service_roles"}
    assert (
        ident["Admin"].permission_set == "AdministratorAccess"
        and ident["Admin"].severity is Severity.HIGH
    )
    assert ident["CorpSamlOps"].source_kind == "saml_federation"
    assert ident["PartnerAccess"].source_kind == "external_trust"
    assert all(r.owner and r.recommended_action for r in mapping.rows())


def test_hard_to_undo_steps_are_marked(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    hard = {s.title for s in rb.steps if s.reversibility is Reversibility.HARD_TO_UNDO}
    assert any("Config recorders" in t for t in hard)
    assert any("Enroll the account in Control Tower" in t for t in hard)
    assert any("root access keys" in t for t in hard)


def test_standalone_without_control_tower_has_no_ct_steps(data: dict[str, Any]) -> None:
    snap = data["snap"].model_copy(
        update={"control_tower": data["snap"].control_tower.model_copy(update={"enabled": False})}
    )
    _, rb = _gen({**data, "snap": snap})
    text = "\n".join(c for s in rb.steps for c in s.commands)
    assert "AWSControlTowerExecution" not in text
    assert any("No Control Tower" in w for w in rb.warnings)


def test_member_of_old_org_gets_a_leave_step(data: dict[str, Any]) -> None:
    state = data["state"].model_copy(
        update={
            "organization_id": "o-oldorg0001",
            "organization_management_account_id": "444444444444",
        }
    )
    _, rb = _gen({**data, "state": state})
    p02 = [s for s in rb.steps if s.phase_id == "P02"]
    assert (
        p02
        and "leave-organization" in p02[0].commands[0]
        and p02[0].reversibility is Reversibility.HARD_TO_UNDO
    )


def test_own_organization_is_critical(data: dict[str, Any]) -> None:
    state = data["state"].model_copy(
        update={"organization_id": "o-oldorg0001", "organization_management_account_id": ACQ}
    )
    _, rb = _gen({**data, "state": state})
    assert any("delete-organization" in c for s in rb.steps for c in s.commands)


def test_no_account_ids_outside_the_fixture(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    found = set(re.findall(r"(?<![0-9a-zA-Z-])\d{12}(?![0-9])", rb.model_dump_json()))
    assert found <= {
        "111111111111",
        "222222222222",
        "333333333333",
        "444444444444",
        "555555555555",
        "666666666666",
    }


# ------------------------------------------------------------------ schema validators


def _step(**kw: Any) -> RunbookStep:
    base: dict[str, Any] = {
        "step_id": "P00-01", "phase_id": "P00", "title": "t", "why": "w",
        "run_as": RunAs(account_label="a", role=OwnerRole.ACQUIRED_ADMIN),
        "commands": ["aws sts get-caller-identity"],
        "check": StepCheck(commands=["true"], expect="ok"), "rollback": StepRollback(note="none"),
    }  # fmt: skip
    return RunbookStep(**{**base, **kw})


def test_step_needs_commands_or_console() -> None:
    with pytest.raises(ValidationError):
        _step(commands=[])


def test_hard_to_undo_needs_reason() -> None:
    with pytest.raises(ValidationError):
        _step(reversibility=Reversibility.HARD_TO_UNDO)


def test_check_needs_commands_or_console() -> None:
    with pytest.raises(ValidationError):
        _step(check=StepCheck(expect="looks fine"))


def _runbook(steps: list[RunbookStep]) -> Runbook:
    from acquirekit.outputs.schemas.runbook_schema import RunbookPhase

    return Runbook(
        generated_at=NOW, acquired_account_id=ACQ, target_ou_path="Root/X",
        phases=[RunbookPhase(phase_id="P00", number=0, name="n", goal="g", steps=steps)],
    )  # fmt: skip


def test_runbook_rejects_use_before_set_variable() -> None:
    with pytest.raises(ValidationError, match="TARGET_OU_ID"):
        _runbook([_step(commands=["aws organizations list-parents --child-id $TARGET_OU_ID"])])
    ok = _runbook([_step(commands=["export TARGET_OU_ID=x"], exports=["TARGET_OU_ID"]),
                   _step(step_id="P00-02", commands=["echo $TARGET_OU_ID"], depends_on=["P00-01"])])  # fmt: skip
    assert len(ok.steps) == 2


def test_runbook_rejects_forward_dependency_and_duplicates() -> None:
    with pytest.raises(ValidationError, match="depends on"):
        _runbook([_step(depends_on=["P00-09"])])
    with pytest.raises(ValidationError, match="duplicate"):
        _runbook([_step(), _step()])


# ------------------------------------------------------------------ print-only script


def test_script_prints_and_never_runs(data: dict[str, Any], tmp_path: Path) -> None:
    mapping, rb = _gen(data)
    write_outputs(mapping, rb, tmp_path)
    marker = tmp_path / "ran"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for tool in ("aws", "acquirekit", "touch", "rm"):
        fake = bindir / tool
        fake.write_text(f"#!/bin/sh\necho {tool} >> {marker}\n")
        fake.chmod(0o755)
    proc = subprocess.run(  # noqa: S603
        ["/bin/bash", str(tmp_path / "runbook.sh")],  # noqa: S607
        capture_output=True, text=True, env={"PATH": f"{bindir}:/usr/bin:/bin"}, check=True, cwd=tmp_path,
    )  # fmt: skip
    assert not marker.exists()
    assert "aws organizations invite-account-to-organization" in proc.stdout
    assert "$TARGET_OU_ID" in proc.stdout  # printed as text, not expanded
    for s in rb.steps:
        assert s.step_id in proc.stdout


# ------------------------------------------------------------------ CLI


def test_cli_writes_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main([
        "--inventory", str(FIX / "inventory.json"), "--org-snapshot", str(FIX / "organization_snapshot.json"),
        "--account-state", str(FIX / "account_state.json"), "--landing-zone", str(FIX / "landing_zone_report.json"),
        "--parent-inventory", str(FIX / "parent_inventory.json"), "--output-dir", str(tmp_path),
    ])  # fmt: skip
    assert code == 0
    assert {p.name for p in tmp_path.iterdir()} == {
        "account_mapping.json",
        "account_mapping.md",
        "runbook.json",
        "runbook.md",
        "runbook.sh",
    }
    assert "steps in" in capsys.readouterr().out


def test_cli_rejects_bad_input(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert (
        main(
            [
                "--inventory",
                str(bad),
                "--org-snapshot",
                str(bad),
                "--account-state",
                str(bad),
                "--landing-zone",
                str(bad),
            ]
        )
        == 2
    )


def test_unified_cli_routes_runbook(tmp_path: Path) -> None:
    from acquirekit import cli

    argv = ["--inventory", str(FIX / "inventory.json"), "--org-snapshot", str(FIX / "organization_snapshot.json"),
            "--account-state", str(FIX / "account_state.json"), "--landing-zone", str(FIX / "landing_zone_report.json"),
            "--output-dir", str(tmp_path), "--no-script"]  # fmt: skip
    assert cli.main(["runbook", *argv]) == 0
    assert (tmp_path / "runbook.json").exists() and not (tmp_path / "runbook.sh").exists()


def test_report_includes_mapping_and_runbook(tmp_path: Path) -> None:
    from acquirekit.report import build_report

    for name in ("account_mapping.json", "runbook.json"):
        shutil.copy(FIX / "expected" / name, tmp_path / name)
    html = build_report(tmp_path).read_text(encoding="utf-8")
    assert 'id="mapping"' in html and 'id="runbook"' in html
    assert "Build a replacement for vpc-0aaa0000000000001" in html
    assert "<script" not in html.lower()


# ------------------------------------------------------------------ properties

_nets = st.builds(
    lambda a, p: ipaddress.ip_network((a << 8, p), strict=False),
    st.integers(min_value=10 << 16, max_value=(10 << 16) + 255),
    st.integers(min_value=16, max_value=24),
)


@given(used=st.lists(_nets, max_size=30), prefix=st.integers(min_value=16, max_value=28))
def test_free_block_never_overlaps(used: list[ipaddress.IPv4Network], prefix: int) -> None:
    block = free_block(prefix, used)
    assert block is not None
    assert block.prefixlen == prefix and not any(block.overlaps(u) for u in used)


@settings(
    max_examples=40, suppress_health_check=[HealthCheck.function_scoped_fixture], deadline=None
)
@given(
    mfa=st.booleans(), keys=st.booleans(), config=st.booleans(), ct=st.booleans(),
    member=st.sampled_from(["none", "member", "own"]), foreign_admin=st.booleans(),
)  # fmt: skip
def test_runbook_always_valid(
    data: dict[str, Any],
    mfa: bool,
    keys: bool,
    config: bool,
    ct: bool,
    member: str,
    foreign_admin: bool,
) -> None:
    state = data["state"]
    upd: dict[str, Any] = {
        "root_mfa_enabled": mfa, "root_has_access_keys": keys,
        "config_recorders": state.config_recorders if config else [],
        "guardduty": [g.model_copy(update={"administrator_account_id": "444444444444" if foreign_admin else None}) for g in state.guardduty],
    }  # fmt: skip
    if member != "none":
        upd["organization_id"] = "o-oldorg0001"
        upd["organization_management_account_id"] = ACQ if member == "own" else "444444444444"
    snap = data["snap"].model_copy(
        update={"control_tower": data["snap"].control_tower.model_copy(update={"enabled": ct})}
    )
    mapping, rb = _gen({**data, "state": state.model_copy(update=upd), "snap": snap})
    ids = [s.step_id for s in rb.steps]
    assert len(ids) == len(set(ids))
    assert (
        Runbook.model_validate_json(rb.model_dump_json()) == rb
    )  # validators hold on a round trip
    assert AccountMapping.model_validate_json(mapping.model_dump_json()) == mapping
    assert json.loads(rb.model_dump_json())["phases"][0]["phase_id"] == "P00"
    # Phases stay in order.
    nums = [p.number for p in rb.phases]
    assert nums == sorted(nums)


@settings(
    max_examples=30, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(extra=st.lists(st.integers(min_value=0, max_value=200), max_size=6, unique=True))
def test_proposed_ranges_are_disjoint(data: dict[str, Any], extra: list[int]) -> None:
    """Proposed ranges never overlap the parent, each other, or the account's own VPCs."""
    inv: EnvironmentInventory = data["inv"]
    vpcs = list(inv.vpcs)
    for n in extra:  # more overlapping VPCs, each with the parent's 10.0.0.0/16 inside
        vpcs.append(
            vpcs[2].model_copy(
                update={"vpc_id": f"vpc-0x{n:015d}", "cidr_block": f"10.0.{n}.0/24", "subnets": []}
            )
        )
    mapping, _ = _gen({**data, "inv": inv.model_copy(update={"vpcs": vpcs})})
    proposed = [ipaddress.ip_network(c.proposed_cidr) for c in mapping.cidr if c.proposed_cidr]
    parent_nets = [ipaddress.ip_network(c) for v in data["parent"].vpcs for c in [v.cidr_block]]
    own = [ipaddress.ip_network(v.cidr_block) for v in vpcs]
    for i, a in enumerate(proposed):
        assert not any(a.overlaps(p) for p in parent_nets)
        assert not any(a.overlaps(b) for b in proposed[i + 1 :])
        assert not any(a.overlaps(o) for o in own)


# ------------------------------------------------------------------ fixes from the independent review


def test_every_used_variable_can_be_set_again(data: dict[str, Any]) -> None:
    """A step run in a new shell can set each variable it uses (a lookup or a declared input)."""
    from acquirekit.outputs.schemas.runbook_schema import used_variables

    _, rb = _gen(data)
    declared = {v.name for v in rb.variables}
    for s in rb.steps:
        text = "\n".join([*s.commands, *s.check.commands, *s.rollback.commands])
        missing = used_variables(text) - set(s.exports) - declared
        have = used_variables("\n".join(s.recover)) | {
            m for line in s.recover for m in re.findall(r"export ([A-Z0-9_]+)=", line)
        }
        assert missing <= have, (s.step_id, sorted(missing - have))


def test_ids_in_commands_are_well_formed(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    text = "\n".join(
        c for s in rb.steps for c in [*s.commands, *s.check.commands, *s.rollback.commands]
    )
    for found in re.findall(r"(?<![\w-])(?:subnet|vpc)-([0-9a-f]+)(?![\w-])", text):
        assert len(found) in (8, 17), found


def test_attachment_accept_is_not_undone_and_waits(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    accept = [s for s in rb.steps if s.title.startswith("Accept the attachment")]
    assert accept and all("|| true" not in c for s in accept for c in s.commands)
    assert all("accept-transit-gateway-vpc-attachment" in s.commands[0] for s in accept)
    undone = " ".join(s.title for s in rb.steps if s.phase_id == "P11")
    assert "Accept the attachment" not in undone
    assert not any("reject-transit-gateway" in c for s in rb.steps for c in s.commands)


def test_rollback_covers_enrolment_ou_and_workload_moves(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    titles = [s.title for s in rb.steps if s.phase_id == "P11"]
    assert any("Enroll the account in Control Tower" in t for t in titles)
    assert any("Register Root/Acquisitions" in t for t in titles)
    assert any("Move the workloads" in t for t in titles)
    # the Control Tower undo comes before the undo of the move and the OU
    order = {t.split(":")[0]: i for i, t in enumerate(titles)}
    enroll = next(k for k, t in zip(order, titles, strict=False) if "Enroll" in t)
    ou = next(k for k, t in zip(order, titles, strict=False) if "Create the OU" in t)
    assert order[enroll] < order[ou]
    assert any(
        s.reversibility is Reversibility.HARD_TO_UNDO for s in rb.steps if s.phase_id == "P11"
    )


def test_workloads_move_after_the_network_is_ready(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    p08 = [s.title for s in rb.steps if s.phase_id == "P08"]
    first = next(i for i, t in enumerate(p08) if t.startswith("Move the workloads"))
    assert any(t.startswith("Route the parent ranges") for t in p08[:first])


def test_identity_groups_get_members_and_old_users_wait(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    add = next(s for s in rb.steps if s.title == "Add people to the new groups")
    retire = next(s for s in rb.steps if s.title.startswith("Retire the old IAM users"))
    assert add.step_id in retire.depends_on


def test_root_keys_are_deactivated_before_they_are_deleted(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    titles = [s.title for s in rb.steps]
    assert titles.index("Deactivate the root access keys") < titles.index(
        "Delete the root access keys"
    )
    assert (
        next(s for s in rb.steps if s.title == "Deactivate the root access keys").phase_id == "P01"
    )


def test_config_delivery_channel_commands_name_a_region(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    for s in rb.steps:
        for c in [*s.commands, *s.rollback.commands]:
            for line in c.splitlines():
                if "delete-delivery-channel" in line:
                    assert (
                        "--region" in line.split('"$(')[0] or "--region" in line.split(')"')[-1]
                    ), line


def test_checks_for_deleted_things_test_the_error_code(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    for s in rb.steps:
        for c in s.check.commands:
            assert "STILL-THERE" not in c and "STILL-IN-ORG" not in c, (s.step_id, c)


def test_values_from_another_account_are_pasted_not_looked_up(data: dict[str, Any]) -> None:
    _, rb = _gen(data)
    p07 = [s for s in rb.steps if s.title.startswith("Enrol the account in")]
    assert p07 and all(any("ACQUIRED_EMAIL='<" in r for r in s.recover) for s in p07)
    accept = next(s for s in rb.steps if s.title.startswith("Accept the attachment"))
    assert any(r.startswith("export NEW_VPC_1='<") for r in accept.recover)
    assert not any("describe-vpcs" in r for r in accept.recover)
