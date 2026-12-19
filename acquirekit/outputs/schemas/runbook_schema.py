"""Migration runbook schema (``runbook.json``).

An ordered, phased list of steps an administrator can run to bring one acquired account
into the parent's AWS Organization (and Control Tower landing zone). AcquireKit only
writes the runbook; it never runs it.

Every step names who runs it and in which account, the AWS CLI commands (or a console
path), a check that proves it worked, a rollback and its dependencies. Steps that are hard
to undo are marked. Shell variables (``$NAME``) must be declared in ``variables`` or set by
an earlier step's ``exports``; a validator enforces this so no step uses a value that does
not exist yet.
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from acquirekit.outputs.schemas.account_mapping_schema import OwnerRole
from acquirekit.outputs.schemas.inventory_schema import Severity

STEP_ID_PATTERN = r"^P\d{2}-\d{2}$"
_VAR = re.compile(r"\$\{?([A-Z][A-Z0-9_]*)\}?")


class Reversibility(str, Enum):
    REVERSIBLE = "REVERSIBLE"
    HARD_TO_UNDO = "HARD_TO_UNDO"


class RunAs(BaseModel):
    """Which account and which kind of administrator runs a step."""

    model_config = ConfigDict(extra="forbid")

    account_id: str | None = Field(default=None, pattern=r"^\d{12}$")
    account_label: str = Field(min_length=1)
    role: OwnerRole


class StepCheck(BaseModel):
    """A check that proves the step worked."""

    model_config = ConfigDict(extra="forbid")

    commands: list[str] = Field(default_factory=list)
    expect: str = Field(min_length=1, description="What a good result looks like.")


class StepRollback(BaseModel):
    """How to undo the step."""

    model_config = ConfigDict(extra="forbid")

    commands: list[str] = Field(default_factory=list)
    note: str = Field(min_length=1)
    run_as: RunAs | None = Field(
        default=None, description="Who runs the rollback, when it is not the step's own runner."
    )
    verify: list[str] = Field(
        default_factory=list,
        description="Commands that prove the rollback worked. Used by the P11 rollback steps.",
    )


class RunbookStep(BaseModel):
    """One step of the runbook."""

    model_config = ConfigDict(extra="forbid")

    step_id: str = Field(pattern=STEP_ID_PATTERN)
    phase_id: str = Field(pattern=r"^P\d{2}$")
    title: str = Field(min_length=1)
    why: str = Field(min_length=1)
    run_as: RunAs
    region: str | None = Field(default=None, description="Region the commands target, if any.")
    commands: list[str] = Field(default_factory=list)
    console_path: str | None = Field(
        default=None, description="Console click path, when there is no CLI command."
    )
    exports: list[str] = Field(
        default_factory=list, description="Shell variables the commands set for later steps."
    )
    recover: list[str] = Field(
        default_factory=list,
        description="Commands that set the variables this step uses again, for a new shell or "
        "account. Each one is a read-only lookup.",
    )
    check: StepCheck
    rollback: StepRollback
    depends_on: list[str] = Field(default_factory=list)
    reversibility: Reversibility = Reversibility.REVERSIBLE
    hard_to_undo_reason: str | None = None
    severity: Severity = Severity.INFO
    addresses: list[str] = Field(
        default_factory=list, description="Finding or mapping ids this step resolves."
    )
    est_minutes: int = Field(default=5, ge=0)

    @model_validator(mode="after")
    def _check_step(self) -> Self:
        if not self.commands and not self.console_path:
            raise ValueError(f"{self.step_id}: a step needs commands or a console path")
        if self.reversibility is Reversibility.HARD_TO_UNDO and not self.hard_to_undo_reason:
            raise ValueError(f"{self.step_id}: a hard-to-undo step needs a reason")
        if not self.check.commands and "console" not in self.check.expect.lower():
            raise ValueError(f"{self.step_id}: a check needs commands, or a console check")
        return self

    @property
    def hard_to_undo(self) -> bool:
        return self.reversibility is Reversibility.HARD_TO_UNDO


class RunbookPhase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    phase_id: str = Field(pattern=r"^P\d{2}$")
    number: int = Field(ge=0)
    name: str = Field(min_length=1)
    goal: str = Field(min_length=1)
    steps: list[RunbookStep] = Field(default_factory=list)


class RunbookVariable(BaseModel):
    """A value the administrator provides before starting."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[A-Z][A-Z0-9_]*$")
    description: str = Field(min_length=1)


def used_variables(text: str) -> set[str]:
    """Upper-case shell variables a command uses (``$NAME`` or ``${NAME}``)."""
    return set(_VAR.findall(text))


class Runbook(BaseModel):
    """The migration runbook for one acquired account."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    generated_at: datetime
    acquired_account_id: str = Field(pattern=r"^\d{12}$")
    management_account_id: str | None = Field(default=None, pattern=r"^\d{12}$")
    parent_organization_id: str | None = None
    control_tower_enabled: bool = False
    target_ou_path: str
    variables: list[RunbookVariable] = Field(default_factory=list)
    phases: list[RunbookPhase] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    @property
    def steps(self) -> list[RunbookStep]:
        return [s for p in self.phases for s in p.steps]

    @model_validator(mode="after")
    def _check_order(self) -> Self:
        """Unique ids, dependencies point backwards, variables are set before use."""
        seen: set[str] = set()
        known = {v.name for v in self.variables}
        for phase in self.phases:
            for step in phase.steps:
                if step.step_id in seen:
                    raise ValueError(f"duplicate step id {step.step_id}")
                if not step.step_id.startswith(phase.phase_id):
                    raise ValueError(f"{step.step_id} is not in phase {phase.phase_id}")
                missing = [d for d in step.depends_on if d not in seen]
                if missing:
                    raise ValueError(f"{step.step_id} depends on later or unknown steps {missing}")
                text = "\n".join([*step.commands, *step.check.commands, *step.rollback.commands])
                unset = sorted(used_variables(text) - known - set(step.exports))
                if unset:
                    raise ValueError(f"{step.step_id} uses variables set nowhere before: {unset}")
                seen.add(step.step_id)
                known |= set(step.exports)
        return self


__all__ = [
    "STEP_ID_PATTERN",
    "Reversibility",
    "Runbook",
    "RunbookPhase",
    "RunbookStep",
    "RunbookVariable",
    "RunAs",
    "StepCheck",
    "StepRollback",
    "used_variables",
]
