"""Deterministic migration runbook. A pure function: no AWS calls, no I/O, no model.

``build_runbook`` turns the management-account mapping and the source data into ordered,
phased steps. Real values (account ids, OU ids, Regions, VPC and subnet ids, detector ids,
recorder names, permission-set names) come from the data. A value that only exists at run
time (a handshake id, an OU id created in an earlier step) is read by a command in an
earlier step and held in a shell variable. The commands are text. Nothing here runs them.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime

from acquirekit.agent.tools.runbook.mapping import _net, _vpc_cidrs
from acquirekit.outputs.schemas.account_mapping_schema import (
    AccountMapping,
    CidrMapping,
    IdentityMapping,
    OwnerRole,
)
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
    RunbookPhase,
    RunbookStep,
    RunbookVariable,
    StepCheck,
    StepRollback,
)

_PHASES = [
    (
        "P00",
        "Pre-flight checks",
        "Confirm who you are, what state both accounts are in, and keep evidence.",
    ),
    (
        "P01",
        "Fix blockers in the acquired account",
        "Remove what stops the account from joining or being enrolled.",
    ),
    (
        "P02",
        "Leave the old organization",
        "Make the account standalone so it can accept an invitation.",
    ),
    ("P03", "Invite from the management account", "Prepare the target OU and send the invitation."),
    ("P04", "Accept the invitation", "Join the parent organization."),
    (
        "P05",
        "Move to the target OU",
        "Place the account where the intended SCPs and controls apply.",
    ),
    ("P06", "Enroll in Control Tower", "Bring the account under the landing zone baseline."),
    ("P07", "Apply the security baseline", "Enrol the account in the central security services."),
    ("P08", "Network join", "Remove overlapping ranges and attach the VPCs to the shared network."),
    ("P09", "Identity cutover", "Give people access through IAM Identity Center."),
    ("P10", "Verify and clean up", "Prove the result and remove what is no longer needed."),
    ("P11", "Rollback", "Undo the changes in reverse order if the migration must stop."),
]
_ROLE_LABEL = {
    OwnerRole.MANAGEMENT_ADMIN: "management account",
    OwnerRole.ACQUIRED_ADMIN: "acquired account",
    OwnerRole.SECURITY_ADMIN: "security (delegated administrator) account",
    OwnerRole.NETWORK_ADMIN: "network account",
    OwnerRole.IDENTITY_ADMIN: "IAM Identity Center administrator account",
    OwnerRole.PLATFORM_TEAM: "management account",
    OwnerRole.APPLICATION_OWNER: "acquired account",
}


def _var(prefix: str, text: str) -> str:
    """A valid upper-case shell variable name, for example ``TGW_ID_US_EAST_1``."""
    return f"{prefix}_{re.sub(r'[^A-Z0-9]+', '_', text.upper()).strip('_')}"


def _regions_flag(regions: list[str]) -> str:
    return " ".join(regions)


class _Builder:
    def __init__(
        self,
        inventory: EnvironmentInventory,
        snapshot: OrganizationSnapshot,
        state: AcquiredAccountState,
        mapping: AccountMapping,
        report: LandingZoneReport,
        parent: EnvironmentInventory | None,
    ) -> None:
        self.inv, self.snap, self.state, self.map, self.report = (
            inventory,
            snapshot,
            state,
            mapping,
            report,
        )
        self.parent = parent
        self.acct = inventory.account_id
        self.mgmt = snapshot.management_account_id
        self.m_id = self.mgmt or "$MGMT_ACCOUNT_ID"
        self.ct = snapshot.control_tower
        arn = self.ct.landing_zone_arn or ""
        m = re.match(r"arn:aws[a-z-]*:controltower:([a-z0-9-]+):", arn)
        self.home = (
            m.group(1)
            if m
            else (self.ct.governed_regions[0] if self.ct.governed_regions else "us-east-1")
        )
        self.phases: dict[str, list[RunbookStep]] = {p[0]: [] for p in _PHASES}
        self.variables: list[RunbookVariable] = []
        self.warnings: list[str] = list(mapping.warnings)
        self.counter: dict[str, int] = {p[0]: 0 for p in _PHASES}
        self.target = mapping.target_ou
        self.ou_ref = self.target.ou_id or "$TARGET_OU_ID"
        self.root = snapshot.root_id or "$ROOT_ID"
        # OU to read policies from before P03 has created the target OU
        self.pre_ou_ref = self.target.ou_id or self.target.parent_ou_id or self.root
        if not snapshot.root_id:
            self.variables.append(
                RunbookVariable(
                    name="ROOT_ID",
                    description="Id of the organization root (r-xxxx). Find it with: aws organizations list-roots --query 'Roots[0].Id' --output text",
                )
            )
        if not self.mgmt:
            self.variables.append(
                RunbookVariable(
                    name="MGMT_ACCOUNT_ID",
                    description="12-digit id of the parent organization's management account.",
                )
            )
        self.regions = sorted(
            {r.region for r in inventory.resources if r.region != "global"}
            | {v.region for v in inventory.vpcs}
        )
        self.baseline_regions = (
            list(self.ct.governed_regions)
            if self.ct.enabled and self.ct.governed_regions
            else (self.regions or [self.home])
        )

    # ---- helpers
    def run_as(
        self, role: OwnerRole, account_id: str | None = None, label: str | None = None
    ) -> RunAs:
        if account_id is None:
            if role in (OwnerRole.ACQUIRED_ADMIN, OwnerRole.APPLICATION_OWNER):
                account_id = self.acct
            elif role in (OwnerRole.MANAGEMENT_ADMIN, OwnerRole.PLATFORM_TEAM):
                account_id = self.mgmt
        return RunAs(account_id=account_id, account_label=label or _ROLE_LABEL[role], role=role)

    def acq(self) -> RunAs:
        return self.run_as(OwnerRole.ACQUIRED_ADMIN)

    def mg(self) -> RunAs:
        return self.run_as(OwnerRole.MANAGEMENT_ADMIN)

    def job_account(self, job: str) -> tuple[str | None, str]:
        row = next((r for r in self.map.shared_jobs if r.job == job), None)
        if row is None:
            return self.mgmt, "management account"
        name = row.parent_account_name
        return row.parent_account_id, f"{name} account" if name else "management account"

    def add(
        self, phase: str, title: str, why: str, run_as: RunAs, *, commands: list[str] | None = None,
        console_path: str | None = None, check: StepCheck, rollback: StepRollback,
        depends_on: list[str] | None = None, hard: str | None = None, severity: Severity = Severity.INFO,
        addresses: list[str] | None = None, minutes: int = 5, region: str | None = None,
        exports: list[str] | None = None,
    ) -> str:  # fmt: skip
        self.counter[phase] += 1
        sid = f"{phase}-{self.counter[phase]:02d}"
        self.phases[phase].append(
            RunbookStep(
                step_id=sid,
                phase_id=phase,
                title=title,
                why=why,
                run_as=run_as,
                region=region,
                commands=commands or [],
                console_path=console_path,
                exports=exports or [],
                check=check,
                rollback=rollback,
                depends_on=depends_on or [],
                reversibility=Reversibility.HARD_TO_UNDO if hard else Reversibility.REVERSIBLE,
                hard_to_undo_reason=hard,
                severity=severity,
                addresses=addresses or [],
                est_minutes=minutes,
            )  # fmt: skip
        )
        return sid

    def last(self, phase: str) -> list[str]:
        steps = self.phases[phase]
        return [steps[-1].step_id] if steps else []

    def all_ids(self, *phases: str) -> list[str]:
        return [s.step_id for p in phases for s in self.phases[p]]

    # ---- phases
    def preflight(self) -> None:
        a, m = self.acct, self.m_id
        s1 = self.add(
            "P00", "Confirm you are signed in to the acquired account",
            "Every later command in this runbook assumes the right account. A wrong account is the most common mistake.",
            self.acq(),
            commands=["aws sts get-caller-identity", "aws organizations describe-organization --query 'Organization.[Id,MasterAccountId]' --output text"],
            check=StepCheck(commands=[f'test "$(aws sts get-caller-identity --query Account --output text)" = "{a}" && echo OK-account'],
                            expect="Prints OK-account. The second command prints an organization id and its management account if the account is already a member, or fails with AWSOrganizationsNotInUseException if it is standalone."),
            rollback=StepRollback(note="Read-only. Nothing to undo."), minutes=2,
        )  # fmt: skip
        s2 = self.add(
            "P00", "Confirm you are signed in to the management account",
            "Invitations, OU changes and moves are made from the management account.",
            self.mg(),
            commands=["aws sts get-caller-identity", "aws organizations describe-organization --query 'Organization.[Id,FeatureSet,MasterAccountId]' --output text"],
            check=StepCheck(commands=[f'test "$(aws organizations describe-organization --query Organization.MasterAccountId --output text)" = "{m}" && test "$(aws organizations describe-organization --query Organization.FeatureSet --output text)" = "ALL" && echo OK-management'],
                            expect="Prints OK-management. The feature set must be ALL for SCPs and Control Tower."),
            rollback=StepRollback(note="Read-only. Nothing to undo."), minutes=2, depends_on=[],
        )  # fmt: skip
        s3 = self.add(
            "P00", "Save a copy of the acquired account's IAM setup",
            "This is the restore point for roles, users and policies if identity work has to be undone.",
            self.acq(),
            commands=[f"aws iam get-account-authorization-details --output json > acquired-{a}-iam-backup.json",
                      f"aws organizations list-accounts --output json > acquired-{a}-old-org-accounts.json 2>/dev/null || true"],
            check=StepCheck(commands=[f"test -s acquired-{a}-iam-backup.json && echo OK-backup"], expect="Prints OK-backup. Keep the file with the change record."),
            rollback=StepRollback(note="Delete the local files. No AWS change was made."), minutes=5, depends_on=[s1],
        )  # fmt: skip
        if self.ct.enabled:
            arn = self.ct.landing_zone_arn
            self.add(
                "P00", "Check the Control Tower landing zone is healthy",
                f"Enrolment fails on a drifted landing zone. Version {self.ct.version}, latest available {self.ct.latest_available_version}.",
                self.mg(), region=self.home,
                commands=[f"aws controltower get-landing-zone --landing-zone-identifier {arn} --region {self.home} --query 'landingZone.[status,driftStatus.status,version]' --output text"],
                check=StepCheck(commands=[f'test "$(aws controltower get-landing-zone --landing-zone-identifier {arn} --region {self.home} --query \'landingZone.driftStatus.status\' --output text)" = "IN_SYNC" && echo OK-in-sync'],
                                expect="Prints OK-in-sync."),
                rollback=StepRollback(note="Read-only. Nothing to undo."), depends_on=[s2], minutes=3,
                severity=Severity.HIGH if self.ct.drift_status == "DRIFTED" else Severity.INFO,
            )  # fmt: skip
        self.add(
            "P00", "Agree billing, support plan and credits with finance",
            "After the move, charges go to the management account. The account's own payment method, credits, Savings Plans and reserved capacity change owner or sharing.",
            self.mg(),
            console_path="Billing and Cost Management > Payment preferences (acquired account), then Billing > Billing preferences > Sharing preferences (management account)",
            check=StepCheck(expect="Console: finance has confirmed in the change ticket who pays and whether credits and commitments are shared."),
            rollback=StepRollback(note="Decision only. Nothing to undo."), depends_on=[s1, s2, s3], minutes=30,
        )  # fmt: skip

    def blockers(self) -> None:
        a, st = self.acct, self.state
        base = self.all_ids("P00")[:2]
        if self.ct.enabled and self.ct.drift_status == "DRIFTED":
            self.add(
                "P01", "Repair Control Tower drift", "The landing zone has drifted. Enrolment can fail until it is repaired.",
                self.mg(), console_path="AWS Control Tower > Landing zone settings > Repair landing zone", region=self.home,
                check=StepCheck(commands=[f'test "$(aws controltower get-landing-zone --landing-zone-identifier {self.ct.landing_zone_arn} --region {self.home} --query \'landingZone.driftStatus.status\' --output text)" = "IN_SYNC" && echo OK-in-sync'], expect="Prints OK-in-sync."),
                rollback=StepRollback(note="A repair cannot be undone. Open an AWS Support case if the repair fails."),
                hard="Control Tower repair re-applies baselines across accounts.", severity=Severity.HIGH, addresses=["LZ-CT-004"], depends_on=base, minutes=60,
            )  # fmt: skip
        if st.root_mfa_enabled is False:
            self.add(
                "P01", "Enable MFA on the root user", "Every account in a governed organization needs root MFA.",
                self.acq(), console_path="Sign in as the root user > account menu > Security credentials > Multi-factor authentication (MFA) > Assign MFA device",
                check=StepCheck(commands=['test "$(aws iam get-account-summary --query SummaryMap.AccountMFAEnabled --output text)" = "1" && echo OK-root-mfa'], expect="Prints OK-root-mfa."),
                rollback=StepRollback(note="Remove the MFA device in the same console page only if the device is lost. Keep MFA on otherwise."),
                severity=Severity.HIGH, addresses=["LZ-ROOT-002"], depends_on=base, minutes=10,
            )  # fmt: skip
        if st.root_has_access_keys:
            self.add(
                "P01", "Delete the root access keys", "Root access keys are a standing risk and landing-zone guardrails expect none.",
                self.acq(), console_path="Sign in as the root user > Security credentials > Access keys > Make inactive, wait a week, then Delete",
                check=StepCheck(commands=['test "$(aws iam get-account-summary --query SummaryMap.AccountAccessKeysPresent --output text)" = "0" && echo OK-no-root-keys'], expect="Prints OK-no-root-keys."),
                rollback=StepRollback(note="While the key is only inactive, make it active again in the same page. After deletion create a new key; the old secret cannot be restored."),
                hard="A deleted access key cannot be restored.", severity=Severity.HIGH, addresses=["LZ-ROOT-001"], depends_on=base, minutes=10,
            )  # fmt: skip
        for imp in self.map.scp_impacts:
            if imp.severity not in (Severity.CRITICAL, Severity.HIGH):
                continue
            self.add(
                "P01", f"Decide: SCP '{imp.policy_name}' {imp.kind.replace('_', ' ')}",
                f"{imp.effect} Denied: {', '.join(imp.denied)}. Affects "
                + (", ".join(f"{x.count} x {x.resource_type}" for x in imp.affected) or "no discovered resource") + ".",
                self.run_as(OwnerRole.PLATFORM_TEAM),
                commands=[f"aws organizations describe-policy --policy-id {imp.policy_id} --query 'Policy.Content' --output text"],
                check=StepCheck(commands=[f"aws organizations list-policies-for-target --target-id {self.pre_ou_ref} --filter SERVICE_CONTROL_POLICY --query 'Policies[].Name' --output text"],
                                expect="Output matches the decision recorded in the ticket: the target OU is changed, an exception SCP is attached, or the resources are retired."),
                rollback=StepRollback(note="Decision only. Detach any exception SCP you added: aws organizations detach-policy."),
                severity=imp.severity, addresses=[imp.policy_id], depends_on=base, minutes=30,
            )  # fmt: skip
        cfg = sorted({(r.region, r.detail) for r in st.config_recorders})
        if self.ct.enabled and cfg:
            regs = [r for r, _ in cfg]
            save = self.add(
                "P01", "Save the AWS Config recorder settings", "The recorder is deleted in the next step. These files let you recreate it.",
                self.acq(),
                commands=[f"aws configservice describe-configuration-recorders --region {r} --query '{{ConfigurationRecorder: ConfigurationRecorders[0]}}' > config-recorder-{r}.json && "
                          f"aws configservice describe-delivery-channels --region {r} --query '{{DeliveryChannel: DeliveryChannels[0]}}' > config-channel-{r}.json" for r in regs],
                check=StepCheck(commands=[f"test -s config-recorder-{r}.json && test -s config-channel-{r}.json && echo OK-{r}" for r in regs], expect="Prints one OK line per Region."),
                rollback=StepRollback(note="Delete the local files."), severity=Severity.HIGH, addresses=["LZ-CT-001"], depends_on=base, minutes=10,
            )  # fmt: skip
            cmds: list[str] = []
            rb: list[str] = []
            for r, name in cfg:
                n = name or "default"
                cmds += [
                    f"aws configservice stop-configuration-recorder --configuration-recorder-name {n} --region {r}",
                    f"aws configservice delete-delivery-channel --delivery-channel-name \"$(aws configservice describe-delivery-channels --region {r} --query 'DeliveryChannels[0].name' --output text)\"",
                    f"aws configservice delete-configuration-recorder --configuration-recorder-name {n} --region {r}",
                ]
                rb += [
                    f"aws configservice put-configuration-recorder --cli-input-json file://config-recorder-{r}.json --region {r}",
                    f"aws configservice put-delivery-channel --cli-input-json file://config-channel-{r}.json --region {r}",
                    f"aws configservice start-configuration-recorder --configuration-recorder-name {n} --region {r}",
                ]
            self.add(
                "P01", "Delete the existing AWS Config recorders", "Control Tower cannot enrol an account that already has a Config recorder or delivery channel.",
                self.acq(), commands=cmds,
                check=StepCheck(commands=[f'test "$(aws configservice describe-configuration-recorders --region {r} --query \'length(ConfigurationRecorders)\' --output text)" = "0" && echo OK-{r}' for r in regs], expect="Prints one OK line per Region."),
                rollback=StepRollback(commands=rb, note="Recreates the recorder and delivery channel from the saved files. Config history already delivered to S3 is not touched."),
                hard="Deleting a recorder stops configuration history; the saved files recreate it but the gap stays.", severity=Severity.HIGH, addresses=["LZ-CT-001"], depends_on=[save], minutes=15,
            )  # fmt: skip
        for label, items, svc in (
            ("GuardDuty", st.guardduty, "guardduty"),
            ("Security Hub", st.security_hub, "securityhub"),
        ):
            foreign = [i for i in items if i.administrator_account_id]
            if not foreign:
                continue
            cmds = []
            for i in foreign:
                if svc == "guardduty":
                    cmds.append(
                        f"aws guardduty disassociate-from-administrator-account --detector-id {i.detail} --region {i.region}"
                    )
                else:
                    cmds.append(
                        f"aws securityhub disassociate-from-administrator-account --region {i.region}"
                    )
            chk = [
                f"aws {svc} get-administrator-account "
                + (f"--detector-id {i.detail} " if svc == "guardduty" else "")
                + f"--region {i.region} --query '{'Administrator' if svc == 'guardduty' else 'Administrator'}.AccountId' --output text"
                for i in foreign[:3]
            ]
            self.add(
                "P01", f"Leave the old {label} administrator", f"The account is a {label} member of another administrator. The parent's delegated administrator must enrol it.",
                self.acq(), commands=cmds, check=StepCheck(commands=chk, expect="Each command prints None or fails with no administrator."),
                rollback=StepRollback(note=f"The old {label} administrator must invite the account again."),
                hard=f"Re-joining needs an invitation from the old {label} administrator.", severity=Severity.MEDIUM, addresses=[f"LZ-SEC-{label.replace(' ', '')}"], depends_on=base, minutes=10,
            )  # fmt: skip
        if self.ct.enabled:
            self.add(
                "P01", "Create the AWSControlTowerExecution role", "Control Tower assumes this role to enrol an existing account. It must exist before enrolment.",
                self.acq(),
                commands=[f"aws iam create-role --role-name AWSControlTowerExecution --assume-role-policy-document '{{\"Version\":\"2012-10-17\",\"Statement\":[{{\"Effect\":\"Allow\",\"Principal\":{{\"AWS\":\"arn:aws:iam::{self.m_id}:root\"}},\"Action\":\"sts:AssumeRole\"}}]}}'",
                          "aws iam attach-role-policy --role-name AWSControlTowerExecution --policy-arn arn:aws:iam::aws:policy/AdministratorAccess"],
                check=StepCheck(commands=["aws iam get-role --role-name AWSControlTowerExecution --query Role.Arn --output text"], expect=f"Prints arn:aws:iam::{a}:role/AWSControlTowerExecution."),
                rollback=StepRollback(commands=["aws iam detach-role-policy --role-name AWSControlTowerExecution --policy-arn arn:aws:iam::aws:policy/AdministratorAccess", "aws iam delete-role --role-name AWSControlTowerExecution"], note="Do this only before enrolment. Control Tower keeps using the role afterwards."),
                depends_on=base, minutes=5,
            )  # fmt: skip

    def old_org(self) -> None:
        st, a = self.state, self.acct
        prior = self.all_ids("P01") + self.all_ids("P00")[:2]
        if st.is_management_account:
            m1 = self.add(
                "P02", "List the members of the account's own organization", "The account manages its own organization and cannot join another until that organization is empty.",
                self.acq(), commands=["aws organizations list-accounts --query 'Accounts[].[Id,Name,Status]' --output table"],
                check=StepCheck(commands=["aws organizations list-accounts --query 'length(Accounts)' --output text"], expect="Prints the member count. Decide for each member whether it is invited into the parent organization or closed."),
                rollback=StepRollback(note="Read-only. Nothing to undo."), severity=Severity.CRITICAL, addresses=["LZ-ORG-001"], depends_on=prior, minutes=15,
            )  # fmt: skip
            self.add(
                "P02", "Remove the member accounts and delete the old organization", "A management account can only leave by deleting its organization.",
                self.acq(),
                commands=[f"for id in $(aws organizations list-accounts --query \"Accounts[?Id!='{a}'].Id\" --output text); do aws organizations remove-account-from-organization --account-id $id; done", "aws organizations delete-organization"],
                check=StepCheck(commands=["aws organizations describe-organization >/dev/null 2>&1 && echo STILL-IN-ORG || echo OK-standalone"], expect="Prints OK-standalone."),
                rollback=StepRollback(note="An organization cannot be restored. Create a new one and invite the members again."),
                hard="Deleting an organization removes its SCPs, OUs and consolidated billing.", severity=Severity.CRITICAL, addresses=["LZ-ORG-001"], depends_on=[m1], minutes=30,
            )  # fmt: skip
            return
        if st.organization_id:
            old_mgmt = st.organization_management_account_id
            self.add(
                "P02", f"Leave organization {st.organization_id}", f"The account is a member of another organization (management account {old_mgmt}).",
                self.acq(), commands=["aws organizations leave-organization"],
                check=StepCheck(commands=["aws organizations describe-organization >/dev/null 2>&1 && echo STILL-IN-ORG || echo OK-standalone"], expect="Prints OK-standalone."),
                rollback=StepRollback(commands=[f"aws organizations invite-account-to-organization --target Id={a},Type=ACCOUNT"], note=f"Run by the OLD organization's management account ({old_mgmt}). The account then accepts the invitation again."),
                hard="The account loses the old organization's SCPs, billing and shared resources. It needs a payment method and a support plan of its own to leave.", severity=Severity.HIGH, addresses=["LZ-ORG-002"], depends_on=prior, minutes=15,
            )  # fmt: skip

    def invite(self) -> None:
        a, t = self.acct, self.target
        prior = self.all_ids("P01", "P02") + self.all_ids("P00")[-1:]
        dep = prior
        if t.create:
            cmds: list[str] = []
            parent = t.parent_ou_id or self.root
            for seg in t.missing_segments:
                cmds.append(
                    f"export TARGET_OU_ID=$(aws organizations create-organizational-unit --parent-id {parent} --name {seg} --query OrganizationalUnit.Id --output text)"
                )
                parent = "$TARGET_OU_ID"
            ou = self.add(
                "P03", f"Create the OU {t.path}", t.reason, self.mg(), commands=cmds, exports=["TARGET_OU_ID"],
                check=StepCheck(commands=["aws organizations describe-organizational-unit --organizational-unit-id $TARGET_OU_ID --query OrganizationalUnit.Name --output text"], expect=f"Prints {t.missing_segments[-1] if t.missing_segments else 'the OU name'}."),
                rollback=StepRollback(commands=["aws organizations delete-organizational-unit --organizational-unit-id $TARGET_OU_ID"], note="Works only while the OU is empty. Delete inner OUs first if you created several."),
                depends_on=dep, minutes=5, severity=Severity.MEDIUM,
            )  # fmt: skip
            dep = [ou]
            if self.ct.enabled:
                reg = self.add(
                    "P03", f"Register {t.path} in Control Tower", "Control Tower only enrols accounts that are in a registered OU.",
                    self.mg(), region=self.home, console_path=f"AWS Control Tower > Organization > select '{t.path}' > Actions > Register OU",
                    check=StepCheck(commands=[f"aws controltower list-enabled-baselines --region {self.home} --query \"enabledBaselines[?contains(targetIdentifier, '$TARGET_OU_ID')].statusSummary.status\" --output text"], expect="Prints SUCCEEDED."),
                    rollback=StepRollback(note=f"Control Tower > Organization > '{t.path}' > Actions > Deregister OU."),
                    depends_on=dep, minutes=45,
                )  # fmt: skip
                dep = [reg]
        self.add(
            "P03", f"Invite account {a} to the organization", "A standalone account joins by accepting an invitation from the management account.",
            self.mg(),
            commands=[f"export HANDSHAKE_ID=$(aws organizations invite-account-to-organization --target Id={a},Type=ACCOUNT --notes 'AcquireKit migration' --query Handshake.Id --output text)"],
            exports=["HANDSHAKE_ID"],
            check=StepCheck(commands=["aws organizations describe-handshake --handshake-id $HANDSHAKE_ID --query Handshake.State --output text"], expect="Prints OPEN."),
            rollback=StepRollback(commands=["aws organizations cancel-handshake --handshake-id $HANDSHAKE_ID"], note="Works while the invitation is still OPEN."),
            depends_on=dep, minutes=5,
        )  # fmt: skip

    def accept(self) -> None:
        a = self.acct
        self.add(
            "P04", "Accept the invitation in the acquired account", "The account joins the parent organization when its administrator accepts.",
            self.acq(),
            commands=["export HANDSHAKE_ID=$(aws organizations list-handshakes-for-account --query \"Handshakes[?State=='OPEN' && Action=='INVITE'].Id | [0]\" --output text)",
                      "aws organizations accept-handshake --handshake-id $HANDSHAKE_ID"],
            exports=["HANDSHAKE_ID"],
            check=StepCheck(commands=[f'test "$(aws organizations describe-organization --query Organization.MasterAccountId --output text)" = "{self.m_id}" && echo OK-joined'], expect="Prints OK-joined."),
            rollback=StepRollback(commands=[f"aws organizations remove-account-from-organization --account-id {a}"], note=f"Run by the management account ({self.m_id}). The account must have a payment method and support plan of its own."),
            hard="Joining changes billing and applies the organization's policies. Leaving again needs a payment method and a support plan on the account.",
            depends_on=self.last("P03"), minutes=5, severity=Severity.MEDIUM,
        )  # fmt: skip
        # the rollback of this step is run by the management account
        self.phases["P04"][-1].rollback.run_as = self.mg()

    def move(self) -> None:
        a = self.acct
        self.add(
            "P05", f"Move the account to {self.target.path}", "SCPs and controls on the target OU apply at once. Do this only after the SCP decisions in P01 are closed.",
            self.mg(),
            commands=[f"aws organizations move-account --account-id {a} --source-parent-id {self.root} --destination-parent-id {self.ou_ref}"],
            check=StepCheck(commands=[f'test "$(aws organizations list-parents --child-id {a} --query \'Parents[0].Id\' --output text)" = "{self.ou_ref}" && echo OK-moved'], expect="Prints OK-moved."),
            rollback=StepRollback(commands=[f"aws organizations move-account --account-id {a} --source-parent-id {self.ou_ref} --destination-parent-id {self.root}"], note="Moves the account back to the root. SCPs of the root apply again."),
            depends_on=self.all_ids("P04") + self.all_ids("P01"), minutes=5, severity=Severity.MEDIUM,
        )  # fmt: skip

    def enroll(self) -> None:
        a = self.acct
        dep = self.last("P05")
        if self.ct.enabled:
            self.add(
                "P06", "Enroll the account in Control Tower", "Enrolment deploys the baseline: CloudTrail, Config, roles and controls.",
                self.mg(), region=self.home,
                console_path=f"AWS Control Tower > Organization > select account {a} > Actions > Enroll account",
                check=StepCheck(commands=[f"aws configservice describe-configuration-recorders --region {self.home} --query 'ConfigurationRecorders[].name' --output text"],
                                expect="Run in the acquired account. The list includes the Control Tower recorder (aws-controltower-BaselineConfigRecorder). The console shows the account as Enrolled."),
                rollback=StepRollback(note="Control Tower > Organization > select the account > Actions > Unmanage account, then delete the baseline resources it left behind. Plan this as a manual clean-up."),
                hard="Enrolment creates baseline stacks, roles and a Config recorder. Unmanaging does not remove them.",
                severity=Severity.MEDIUM, depends_on=dep, minutes=60,
            )  # fmt: skip
        else:
            self.warnings.append(
                "No Control Tower landing zone was found. The baseline in P06 and P07 is manual."
            )
            self.add(
                "P06", "Check that an organization CloudTrail trail exists", "Without Control Tower nothing enrols the account in central logging. An organization trail covers new members automatically.",
                self.mg(),
                commands=["aws cloudtrail describe-trails --query 'trailList[?IsOrganizationTrail==`true`].[Name,HomeRegion,S3BucketName]' --output text"],
                check=StepCheck(commands=["aws cloudtrail describe-trails --query 'length(trailList[?IsOrganizationTrail==`true`])' --output text"], expect="Prints 1 or more. If it prints 0, create an organization trail before you continue."),
                rollback=StepRollback(note="Read-only. Nothing to undo."), depends_on=dep, minutes=5,
            )  # fmt: skip

    def baseline(self) -> None:
        a = self.acct
        regs = self.baseline_regions
        dep = self.all_ids("P06")
        email = self.add(
            "P07", "Read the account's e-mail address", "GuardDuty and Security Hub identify member accounts by id and e-mail.",
            self.mg(), commands=[f"export ACQUIRED_EMAIL=$(aws organizations describe-account --account-id {a} --query Account.Email --output text)"], exports=["ACQUIRED_EMAIL"],
            check=StepCheck(commands=['test -n "$ACQUIRED_EMAIL" && echo OK-email'], expect="Prints OK-email."),
            rollback=StepRollback(note="Read-only. Nothing to undo."), depends_on=dep, minutes=1,
        )  # fmt: skip
        sec_id, sec_label = self.job_account("audit_security")
        who = self.run_as(OwnerRole.SECURITY_ADMIN, sec_id, sec_label)
        delegated = {s for d in self.snap.delegated_admins for s in d.services}
        loop = _regions_flag(regs)
        if "guardduty.amazonaws.com" not in delegated:
            self.warnings.append(
                "GuardDuty has no delegated administrator in this organization. Set one (aws guardduty enable-organization-admin-account) before step P07-02."
            )
        if "securityhub.amazonaws.com" not in delegated:
            self.warnings.append(
                "Security Hub has no delegated administrator in this organization. Set one (aws securityhub enable-organization-admin-account) before step P07-03."
            )
        self.add(
            "P07", "Enrol the account in GuardDuty", f"Run in the GuardDuty delegated administrator account ({sec_label}). Regions: {loop}.",
            who,
            commands=[f"for r in {loop}; do d=$(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text); aws guardduty create-members --region $r --detector-id $d --account-details AccountId={a},Email=$ACQUIRED_EMAIL; done"],
            check=StepCheck(commands=[f"for r in {loop}; do d=$(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text); aws guardduty get-members --region $r --detector-id $d --account-ids {a} --query 'Members[0].RelationshipStatus' --output text; done"], expect="Every Region prints Enabled (or Invited until the member accepts)."),
            rollback=StepRollback(commands=[f"for r in {loop}; do d=$(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text); aws guardduty disassociate-members --region $r --detector-id $d --account-ids {a}; aws guardduty delete-members --region $r --detector-id $d --account-ids {a}; done"], note="Run in the same administrator account."),
            depends_on=[email], minutes=15, addresses=["LZ-SEC-GuardDuty"],
        )  # fmt: skip
        self.add(
            "P07", "Enrol the account in Security Hub", f"Run in the Security Hub delegated administrator account ({sec_label}). Regions: {loop}.",
            who,
            commands=[f"for r in {loop}; do aws securityhub create-members --region $r --account-details AccountId={a},Email=$ACQUIRED_EMAIL; done"],
            check=StepCheck(commands=[f"for r in {loop}; do aws securityhub get-members --region $r --account-ids {a} --query 'Members[0].MemberStatus' --output text; done"], expect="Every Region prints Enabled (or Associated)."),
            rollback=StepRollback(commands=[f"for r in {loop}; do aws securityhub disassociate-members --region $r --account-ids {a}; aws securityhub delete-members --region $r --account-ids {a}; done"], note="Run in the same administrator account."),
            depends_on=[email], minutes=15, addresses=["LZ-SEC-SecurityHub"],
        )  # fmt: skip

    def network(self) -> None:
        a = self.acct
        rows: list[CidrMapping] = [r for r in self.map.cidr if not r.is_default]
        dep0 = self.all_ids("P05")
        if not rows:
            regs = _regions_flag(self.regions or [self.home])
            self.add(
                "P08", "Confirm there is no VPC to join", "Only default VPCs exist (or none), so there is nothing to attach to the shared network.",
                self.acq(),
                commands=[f"for r in {regs}; do aws ec2 describe-vpcs --region $r --filters Name=is-default,Values=false --query 'Vpcs[].[VpcId,CidrBlock]' --output text; done"],
                check=StepCheck(commands=[f"for r in {regs}; do aws ec2 describe-vpcs --region $r --filters Name=is-default,Values=false --query 'length(Vpcs)' --output text; done"], expect="Every Region prints 0."),
                rollback=StepRollback(note="Read-only. Nothing to undo."), depends_on=dep0, minutes=5,
            )  # fmt: skip
            return
        vpcs = {v.vpc_id: v for v in self.inv.vpcs}
        net_id, net_label = self.job_account("network")
        net = self.run_as(OwnerRole.NETWORK_ADMIN, net_id, net_label)
        parent_cidrs = sorted(
            {
                c
                for v in (self.parent.vpcs if self.parent else [])
                if not v.is_default
                for c in _vpc_cidrs(v)
            }
        )
        regions = sorted({r for row in rows for r in row.regions})
        lookups = [
            f"export {_var('TGW_ID', r)}=$(aws ec2 describe-transit-gateways --region {r} --query 'TransitGateways[0].TransitGatewayId' --output text)"
            for r in regions
        ]
        lookups += [
            f"export {_var('TGW_SHARE_ARN', r)}=$(aws ram list-resources --resource-owner SELF --resource-type ec2:TransitGateway --region {r} --query \"resources[?contains(arn, '${_var('TGW_ID', r)}')].resourceShareArn | [0]\" --output text)"
            for r in regions
        ]
        exp = [_var("TGW_ID", r) for r in regions] + [_var("TGW_SHARE_ARN", r) for r in regions]
        find = self.add(
            "P08", "Find the shared transit gateway in each Region", f"Run in the {net_label}. The transit gateway and its resource share are read, not created.",
            net, commands=lookups, exports=exp,
            check=StepCheck(commands=[f'test "${v}" != "None" && test -n "${v}" && echo OK-{v}' for v in exp], expect="Every variable prints OK. If one prints nothing, the Region has no shared transit gateway: ask the network team to create one first."),
            rollback=StepRollback(note="Read-only. Nothing to undo."), depends_on=dep0, minutes=10,
        )  # fmt: skip
        prior = [find]
        for i, row in enumerate(rows, start=1):
            vpc = vpcs.get(row.vpc_ids[0])
            region = row.regions[0]
            vpc_ref = row.vpc_ids[0]
            subnet_refs: list[str] = []
            if row.overlaps and vpc is not None:
                if not row.proposed_cidr:
                    self.warnings.append(
                        f"{row.vpc_ids[0]} overlaps the parent but no free range was found. Get one from IPAM."
                    )
                    continue
                old = _net(vpc.cidr_block)
                new = ipaddress.ip_network(row.proposed_cidr)
                names = [
                    f"export NEW_VPC_{i}=$(aws ec2 create-vpc --cidr-block {row.proposed_cidr} --region {region} --tag-specifications 'ResourceType=vpc,Tags=[{{Key=Name,Value=readdressed-{vpc.vpc_id}}}]' --query Vpc.VpcId --output text)"
                ]
                exports = [f"NEW_VPC_{i}"]
                azs: dict[str, str] = {}
                for j, sn in enumerate(sorted(vpc.subnets, key=lambda s: s.cidr_block), start=1):
                    sn_net = _net(sn.cidr_block)
                    if old is None or sn_net is None:
                        continue
                    shifted = ipaddress.ip_network(
                        (
                            int(new.network_address)
                            + int(sn_net.network_address)
                            - int(old.network_address),
                            sn_net.prefixlen,
                        )
                    )
                    var = f"NEW_SUBNET_{i}_{j}"
                    names.append(
                        f"export {var}=$(aws ec2 create-subnet --vpc-id $NEW_VPC_{i} --cidr-block {shifted} --availability-zone {sn.availability_zone} --region {region} --query Subnet.SubnetId --output text)"
                    )
                    exports.append(var)
                    azs.setdefault(sn.availability_zone, var)
                if len(exports) == 1 and new.prefixlen <= 28:
                    # The inventory lists no subnets: add one small subnet for the attachment.
                    attach_net = next(new.subnets(new_prefix=28))
                    names.append(
                        f"export NEW_SUBNET_{i}_1=$(aws ec2 create-subnet --vpc-id $NEW_VPC_{i} --cidr-block {attach_net} "
                        f"--availability-zone $(aws ec2 describe-availability-zones --region {region} --query 'AvailabilityZones[0].ZoneName' --output text) "
                        f"--region {region} --query Subnet.SubnetId --output text)"
                    )
                    exports.append(f"NEW_SUBNET_{i}_1")
                    azs[f"{region}-attach"] = f"NEW_SUBNET_{i}_1"
                ids = " ".join(f"${v}" for v in exports[1:])
                build = self.add(
                    "P08", f"Build a replacement for {vpc.vpc_id} on {row.proposed_cidr}", f"{vpc.cidr_block} overlaps {', '.join(row.overlaps[:3])}. Build the replacement VPC with the same subnet layout, shifted into the free range.",
                    self.acq(), region=region, commands=names, exports=exports,
                    check=StepCheck(commands=[f"aws ec2 describe-vpcs --vpc-ids $NEW_VPC_{i} --region {region} --query 'Vpcs[0].CidrBlock' --output text"], expect=f"Prints {row.proposed_cidr}."),
                    rollback=StepRollback(commands=([f"for s in {ids}; do aws ec2 delete-subnet --subnet-id $s --region {region}; done"] if ids else []) + [f"aws ec2 delete-vpc --vpc-id $NEW_VPC_{i} --region {region}"], note="Safe while nothing runs in the new VPC."),
                    severity=Severity.CRITICAL, addresses=[f"cidr:{vpc.vpc_id}"], depends_on=prior, minutes=30,
                )  # fmt: skip
                move = self.add(
                    "P08", f"Move the workloads from {vpc.vpc_id} to the new VPC", "Recreate or re-launch each workload in the new subnets (EC2, RDS, Lambda VPC configuration, endpoints, security groups). Only the application owner knows the order.",
                    self.run_as(OwnerRole.APPLICATION_OWNER), region=region,
                    console_path=f"EC2 / RDS / Lambda consoles: move each resource that uses {vpc.vpc_id} to the subnets of the new VPC",
                    check=StepCheck(commands=[f"aws ec2 describe-network-interfaces --filters Name=vpc-id,Values={vpc.vpc_id} --region {region} --query 'length(NetworkInterfaces)' --output text"], expect="Prints 0 when nothing is left in the old VPC."),
                    rollback=StepRollback(note="Point the workloads back at the old VPC. Keep the old VPC until the check passes and the owners sign off."),
                    hard="Moving a database or stateful workload usually has a cut-over window that cannot be repeated cheaply.", severity=Severity.CRITICAL, depends_on=[build], minutes=240,
                )  # fmt: skip
                vpc_ref = f"$NEW_VPC_{i}"
                subnet_refs = [f"${v}" for v in azs.values()]
                prior = [move]
            else:
                subnet_refs = sorted({s.subnet_id for s in (vpc.subnets if vpc else [])})[:3]
            if not subnet_refs:
                self.warnings.append(
                    f"{vpc_ref} has no subnets in the inventory, so no attachment step was written for it."
                )
                continue
            tgw = f"${_var('TGW_ID', region)}"
            share = f"${_var('TGW_SHARE_ARN', region)}"
            sub = " ".join(subnet_refs)
            att = f"TGW_ATTACHMENT_{i}"
            if i == 1 or region not in {r.regions[0] for r in rows[: i - 1]}:
                shared = self.add(
                    "P08", f"Share the transit gateway in {region} with the account", f"Run in the {net_label}.",
                    net, region=region, commands=[f"aws ram associate-resource-share --resource-share-arn {share} --principals {a} --region {region}"],
                    check=StepCheck(commands=[f"aws ram get-resource-share-associations --association-type PRINCIPAL --principal {a} --resource-share-arns {share} --region {region} --query 'resourceShareAssociations[].status' --output text"], expect="Prints ASSOCIATED."),
                    rollback=StepRollback(commands=[f"aws ram disassociate-resource-share --resource-share-arn {share} --principals {a} --region {region}"], note="Run in the same network account."),
                    depends_on=prior, minutes=5,
                )  # fmt: skip
                prior = [shared]
            attach = self.add(
                "P08", f"Attach {row.vpc_ids[0] if not row.overlaps else 'the new VPC'} to the transit gateway", f"Attach one subnet per Availability Zone in {region}.",
                self.acq(), region=region,
                commands=[f"export {att}=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id {tgw} --vpc-id {vpc_ref} --subnet-ids {sub} --region {region} --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)"],
                exports=[att],
                check=StepCheck(commands=[f"aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids ${att} --region {region} --query 'TransitGatewayVpcAttachments[0].State' --output text"], expect="Prints pendingAcceptance (accept it in the next step) or available."),
                rollback=StepRollback(commands=[f"aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id ${att} --region {region}"], note="Traffic over the attachment stops."),
                depends_on=prior, minutes=10, severity=Severity.MEDIUM,
            )  # fmt: skip
            accept = self.add(
                "P08", "Accept the attachment in the network account", "Needed when the transit gateway does not accept attachments automatically. Safe to run when it does.",
                net, region=region,
                commands=[f"aws ec2 accept-transit-gateway-vpc-attachment --transit-gateway-attachment-id ${att} --region {region} || true"],
                check=StepCheck(commands=[f'test "$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids ${att} --region {region} --query \'TransitGatewayVpcAttachments[0].State\' --output text)" = "available" && echo OK-available'], expect="Prints OK-available."),
                rollback=StepRollback(commands=[f"aws ec2 reject-transit-gateway-vpc-attachment --transit-gateway-attachment-id ${att} --region {region}"], note="Rejects the attachment."),
                depends_on=[attach], minutes=5,
            )  # fmt: skip
            if parent_cidrs:
                pc = " ".join(parent_cidrs)
                routes = self.add(
                    "P08", f"Route the parent ranges through the transit gateway for {vpc_ref}", "Adds one route per parent range to every route table of the VPC.",
                    self.acq(), region=region,
                    commands=[f"for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values={vpc_ref} --region {region} --query 'RouteTables[].RouteTableId' --output text); do for dest in {pc}; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id {tgw} --region {region}; done; done"],
                    check=StepCheck(commands=[f"aws ec2 describe-route-tables --filters Name=vpc-id,Values={vpc_ref} --region {region} --query \"length(RouteTables[].Routes[?TransitGatewayId=='{tgw}'][])\" --output text"], expect="Prints a number above 0."),
                    rollback=StepRollback(commands=[f"for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values={vpc_ref} --region {region} --query 'RouteTables[].RouteTableId' --output text); do for dest in {pc}; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region {region}; done; done"], note="Removes the routes again."),
                    depends_on=[accept], minutes=10,
                )  # fmt: skip
                prior = [routes]
            else:
                prior = [accept]

    def identity(self) -> None:
        a = self.acct
        id_acct, id_label = self.job_account("identity_center")
        who = self.run_as(OwnerRole.IDENTITY_ADMIN, id_acct, id_label)
        users = self.add(
            "P09", "List the IAM users and access keys", "Discovery does not list IAM users. You need this list to create their Identity Center accounts.",
            self.acq(),
            commands=[f"aws iam list-users --query 'Users[].[UserName,CreateDate,PasswordLastUsed]' --output table > acquired-{a}-iam-users.txt",
                      f"for u in $(aws iam list-users --query 'Users[].UserName' --output text); do aws iam list-access-keys --user-name $u --query 'AccessKeyMetadata[].[UserName,AccessKeyId,Status]' --output text; done >> acquired-{a}-iam-users.txt"],
            check=StepCheck(commands=[f"test -s acquired-{a}-iam-users.txt && echo OK-users || echo NO-USERS-FOUND"], expect="Prints OK-users, or NO-USERS-FOUND when the account has none."),
            rollback=StepRollback(note="Read-only. Delete the local file."), severity=Severity.MEDIUM, depends_on=self.all_ids("P05"), minutes=10,
        )  # fmt: skip
        look = self.add(
            "P09", "Read the IAM Identity Center instance", f"Run in the {id_label}. Identity Center lives in one Region: {self.home} unless your team chose another.",
            who, region=self.home,
            commands=[f"export SSO_INSTANCE_ARN=$(aws sso-admin list-instances --region {self.home} --query 'Instances[0].InstanceArn' --output text)",
                      f"export IDENTITY_STORE_ID=$(aws sso-admin list-instances --region {self.home} --query 'Instances[0].IdentityStoreId' --output text)"],
            exports=["SSO_INSTANCE_ARN", "IDENTITY_STORE_ID"],
            check=StepCheck(commands=['test "$SSO_INSTANCE_ARN" != "None" && echo OK-instance'], expect="Prints OK-instance. If it fails, IAM Identity Center is not enabled in this Region."),
            rollback=StepRollback(note="Read-only. Nothing to undo."), depends_on=[users], minutes=2,
        )  # fmt: skip
        prior = [look]
        seen: dict[str, int] = {}
        rows: list[IdentityMapping] = [
            r
            for r in self.map.identity
            if r.treatment == "map_to_permission_set" and r.permission_set
        ]
        for row in rows:
            ps = row.permission_set or ""
            if ps in seen:
                continue
            idx = seen[ps] = len(seen) + 1
            names = sorted({n for r in rows if r.permission_set == ps for n in r.source_names})
            ps_var, grp_var = f"PS_ARN_{idx}", f"GROUP_ID_{idx}"
            group = row.group_name or f"Acq-{a}-{ps}"
            managed = row.managed_policies
            lines = [
                f"export {ps_var}=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region {self.home} --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region {self.home} --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1==\"{ps}\" {{print $2}}')",
                f'[ -n "${ps_var}" ] || export {ps_var}=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name {ps} --session-duration PT8H --region {self.home} --query PermissionSet.PermissionSetArn --output text)',
            ]
            for arn in managed:
                if arn.startswith("arn:aws:iam::aws:policy/"):
                    lines.append(
                        f"aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn ${ps_var} --managed-policy-arn {arn} --region {self.home} || true"
                    )
                else:
                    nm = arn.rsplit("/", 1)[-1]
                    lines.append(
                        f"aws sso-admin attach-customer-managed-policy-reference-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn ${ps_var} --customer-managed-policy-reference Name={nm},Path=/ --region {self.home} || true"
                    )
            lines += [
                f"export {grp_var}=$(aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name '{group}' --region {self.home} --query GroupId --output text)",
                f"aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id {a} --target-type AWS_ACCOUNT --permission-set-arn ${ps_var} --principal-type GROUP --principal-id ${grp_var} --region {self.home}",
            ]
            custom = [p for p in managed if not p.startswith("arn:aws:iam::aws:policy/")]
            note = f"Replaces the role(s) {', '.join(names)}."
            if custom:
                note += " Customer-managed policies must exist with the same name in the target account."
            note += " Inline policies are not copied: recreate them in the permission set."
            step = self.add(
                "P09", f"Permission set {ps} and group {group} for account {a}", note, who, region=self.home, commands=lines, exports=[ps_var, grp_var],
                check=StepCheck(commands=[f"aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id {a} --permission-set-arn ${ps_var} --region {self.home} --query 'AccountAssignments[].PrincipalId' --output text"], expect="Prints the group id."),
                rollback=StepRollback(commands=[f"aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id {a} --target-type AWS_ACCOUNT --permission-set-arn ${ps_var} --principal-type GROUP --principal-id ${grp_var} --region {self.home}",
                                                f"aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id ${grp_var} --region {self.home}"], note="Removes the assignment and the new group. The permission set stays (other accounts may use it)."),
                severity=row.severity, depends_on=prior, minutes=15, addresses=[f"identity:{ps}"],
            )  # fmt: skip
            prior = [step]
        ext = [r for r in self.map.identity if r.source_kind == "external_trust"]
        for r in ext:
            name = r.source_names[0]
            self.add(
                "P09", f"Review the outside trust of role {name}", r.detail, self.run_as(OwnerRole.SECURITY_ADMIN, a, "acquired account"),
                commands=[f"aws iam get-role --role-name {name} --query Role.AssumeRolePolicyDocument --output json"],
                check=StepCheck(commands=[f"aws iam get-role --role-name {name} --query 'Role.AssumeRolePolicyDocument.Statement[].Condition' --output json"], expect="Shows an aws:PrincipalOrgID or ExternalId condition, or the call fails because the role was deleted."),
                rollback=StepRollback(note=f"Restore the trust policy from acquired-{a}-iam-backup.json (step P00-03): aws iam update-assume-role-policy."),
                severity=r.severity, depends_on=prior, minutes=15, addresses=[f"identity:{name}"],
            )  # fmt: skip

    def verify(self) -> None:
        a, m = self.acct, self.m_id
        v1 = self.add(
            "P10", "Verify the account is active in the target OU", "Proves the move and the membership.",
            self.mg(),
            commands=[f"aws organizations describe-account --account-id {a} --query 'Account.[Status,JoinedMethod]' --output text", f"aws organizations list-parents --child-id {a} --query 'Parents[0].Id' --output text"],
            check=StepCheck(commands=[f'test "$(aws organizations describe-account --account-id {a} --query Account.Status --output text)" = "ACTIVE" && test "$(aws organizations list-parents --child-id {a} --query \'Parents[0].Id\' --output text)" = "{self.ou_ref}" && echo OK-placed'], expect="Prints OK-placed."),
            rollback=StepRollback(note="Read-only. Nothing to undo."), depends_on=self.all_ids("P05"), minutes=2,
        )  # fmt: skip
        self.add(
            "P10", "Verify with AcquireKit again", "Scan the account and run the landing-zone check once more. The blocker findings must be gone.",
            self.run_as(OwnerRole.PLATFORM_TEAM, None, "operator workstation"),
            commands=[f"acquirekit landing-zone collect-account --target-account {a} --role-arn arn:aws:iam::{a}:role/AcquireKitReadOnlyRole --external-id-file $EXTERNAL_ID_FILE --inventory inventory.json --output-dir verify",
                      f"acquirekit landing-zone check --inventory inventory.json --org-snapshot organization_snapshot.json --account-state verify/account_state.json --target-ou {self.ou_ref} --output-dir verify"],
            check=StepCheck(commands=["grep -c '\"severity\": \"\\(CRITICAL\\|HIGH\\)\"' verify/landing_zone_report.json || true"], expect="Prints 0 for CRITICAL and HIGH findings, or only findings you accepted."),
            rollback=StepRollback(note="Read-only. Delete the verify folder."), depends_on=[v1], minutes=15,
        )  # fmt: skip
        self.variables.append(
            RunbookVariable(
                name="EXTERNAL_ID_FILE",
                description="Path to the file that holds the ExternalId of AcquireKitReadOnlyRole. Needed only for the AcquireKit re-check.",
            )
        )
        sec_id, sec_label = self.job_account("audit_security")
        self.add(
            "P10", "Verify the security administrator", "GuardDuty in the home Region must report the delegated administrator.",
            self.acq(), region=self.home,
            commands=[f"d=$(aws guardduty list-detectors --region {self.home} --query 'DetectorIds[0]' --output text); aws guardduty get-administrator-account --detector-id $d --region {self.home} --query 'Administrator.AccountId' --output text"],
            check=StepCheck(commands=[f"d=$(aws guardduty list-detectors --region {self.home} --query 'DetectorIds[0]' --output text); test \"$(aws guardduty get-administrator-account --detector-id $d --region {self.home} --query 'Administrator.AccountId' --output text)\" = \"{sec_id or m}\" && echo OK-admin"], expect="Prints OK-admin."),
            rollback=StepRollback(note="Read-only. Nothing to undo."), depends_on=[v1], minutes=3,
        )  # fmt: skip
        defaults = [r for r in self.map.cidr if r.is_default]
        if defaults:
            cmds: list[str] = []
            rb: list[str] = []
            for r in defaults:
                region_of = {v.vpc_id: v.region for v in self.inv.vpcs}
                for vid in r.vpc_ids:
                    reg = region_of[vid]
                    cmds.append(
                        f"for s in $(aws ec2 describe-subnets --filters Name=vpc-id,Values={vid} --region {reg} --query 'Subnets[].SubnetId' --output text); do aws ec2 delete-subnet --subnet-id $s --region {reg}; done; for g in $(aws ec2 describe-internet-gateways --filters Name=attachment.vpc-id,Values={vid} --region {reg} --query 'InternetGateways[].InternetGatewayId' --output text); do aws ec2 detach-internet-gateway --internet-gateway-id $g --vpc-id {vid} --region {reg}; aws ec2 delete-internet-gateway --internet-gateway-id $g --region {reg}; done; aws ec2 delete-vpc --vpc-id {vid} --region {reg}"
                    )
            regs = sorted({v.region for v in self.inv.vpcs if v.is_default})
            rb = [
                f"for r in {_regions_flag(regs)}; do aws ec2 create-default-vpc --region $r; done"
            ]
            ck = [
                f"for r in {_regions_flag(regs)}; do aws ec2 describe-vpcs --region $r --filters Name=is-default,Values=true --query 'length(Vpcs)' --output text; done"
            ]
            self.add(
                "P10", "Delete the unused default VPCs", f"Default VPCs in {len(regs)} Region(s) are not attached to the shared network. Check that nothing runs in them first.",
                self.acq(), commands=cmds, check=StepCheck(commands=ck, expect="Every Region prints 0."),
                rollback=StepRollback(commands=rb, note="Creates new default VPCs (new ids, same default ranges)."),
                severity=Severity.LOW, addresses=["LZ-VPC-001"], depends_on=[v1], minutes=20,
            )  # fmt: skip
        own = [t.name for t in self.state.trails if not t.is_organization_trail]
        if own and self.ct.enabled:
            self.add(
                "P10", "Delete the duplicate account-level CloudTrail trails", "Control Tower's organization trail now records the same events. Confirm the central log archive has them first.",
                self.acq(), region=self.home, commands=[f"aws cloudtrail delete-trail --name {n} --region {self.home}" for n in own],
                check=StepCheck(commands=["aws cloudtrail describe-trails --query 'trailList[].[Name,IsOrganizationTrail]' --output text"], expect="Only organization trails are listed."),
                rollback=StepRollback(note=f"Recreate the trail with aws cloudtrail create-trail using the name(s) {', '.join(own)} and the same S3 bucket. Logs already delivered stay in the bucket."),
                hard="A deleted trail stops delivering to its bucket until you recreate it.", severity=Severity.LOW, addresses=["LZ-CT-002"], depends_on=[v1], minutes=10,
            )  # fmt: skip
        self.add(
            "P10", "Remove the AcquireKit read-only role", "The assessment is over. Remove the access you gave it.",
            self.acq(), region="us-east-1", commands=["aws cloudformation delete-stack --stack-name AcquireKitReadOnlyRole --region us-east-1"],
            check=StepCheck(commands=["aws iam get-role --role-name AcquireKitReadOnlyRole >/dev/null 2>&1 && echo STILL-THERE || echo OK-removed"], expect="Prints OK-removed. Use the Region where you created the stack if it was not us-east-1."),
            rollback=StepRollback(note="Deploy the customer template (acquirekit/iam/acquired_role.yaml) again."), depends_on=[v1], minutes=5,
        )  # fmt: skip
        self.add(
            "P10", "Retire the old IAM users and human roles", "After two weeks of working Identity Center sign-ins, delete what P09 replaced.",
            self.run_as(OwnerRole.IDENTITY_ADMIN, a, "acquired account"), console_path=f"IAM > Users and IAM > Roles in account {a}: delete the users listed in acquired-{a}-iam-users.txt and the roles mapped in P09",
            check=StepCheck(commands=["aws iam list-users --query 'length(Users)' --output text"], expect="Prints 0 (or only service users you decided to keep)."),
            rollback=StepRollback(note=f"Recreate users and roles from acquired-{a}-iam-backup.json (step P00-03). Passwords and access-key secrets cannot be restored."),
            hard="Deleted users lose passwords and access-key secrets for good.", severity=Severity.MEDIUM, depends_on=[v1], minutes=30,
        )  # fmt: skip

    def rollback_phase(self) -> None:
        originals = [
            s
            for p in ("P09", "P08", "P07", "P06", "P05", "P04", "P03", "P02", "P01")
            for s in reversed(self.phases[p])
            if s.rollback.commands
        ]
        prev: list[str] = self.all_ids("P10")[-1:]
        for s in originals:
            rid = self.add(
                "P11", f"Undo {s.step_id}: {s.title}", f"Only if the migration must stop. {s.rollback.note}",
                s.rollback.run_as or s.run_as, region=s.region, commands=list(s.rollback.commands),
                check=StepCheck(commands=list(s.check.commands), expect=f"The check from {s.step_id} no longer shows the changed state (it fails or shows the old value)." ),
                rollback=StepRollback(commands=list(s.commands), note=f"Re-run the commands of {s.step_id}."),
                severity=Severity.INFO, depends_on=prev or None, minutes=s.est_minutes,
            )  # fmt: skip
            prev = [rid]

    def build(self, now: datetime | None) -> Runbook:
        self.preflight()
        self.blockers()
        self.old_org()
        self.invite()
        self.accept()
        self.move()
        self.enroll()
        self.baseline()
        self.network()
        self.identity()
        self.verify()
        self.rollback_phase()
        variables = list({v.name: v for v in self.variables}.values())
        phases = [
            RunbookPhase(
                phase_id=pid, number=int(pid[1:]), name=name, goal=goal, steps=self.phases[pid]
            )
            for pid, name, goal in _PHASES
            if self.phases[pid]
        ]
        return Runbook(
            generated_at=now or datetime.now(UTC), acquired_account_id=self.acct,
            management_account_id=self.mgmt, parent_organization_id=self.snap.organization_id,
            control_tower_enabled=self.ct.enabled, target_ou_path=self.target.path,
            variables=variables, phases=phases, warnings=self.warnings,
        )  # fmt: skip


def build_runbook(
    inventory: EnvironmentInventory,
    snapshot: OrganizationSnapshot,
    state: AcquiredAccountState,
    mapping: AccountMapping,
    report: LandingZoneReport,
    parent: EnvironmentInventory | None = None,
    *,
    now: datetime | None = None,
) -> Runbook:
    """Build the ordered runbook for one acquired account."""
    return _Builder(inventory, snapshot, state, mapping, report, parent).build(now)
