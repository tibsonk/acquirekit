# Design Document: Module 5 — Integration Tracker

## Overview

Module 5 (Integration Tracker) is the Phase 3 deliverable for AcquireKit. It consumes a `MergePlan` produced by Module 4 and monitors integration task progress by querying AWS Config rule compliance status in the acquired account. The tracker maps each plan task to expected AWS Config rule evaluations, polls for compliance state, determines task status (`NOT_STARTED`, `IN_PROGRESS`, `COMPLETED`, `BLOCKED`), and identifies blockers caused by unmet dependencies.

The module is **stateless**: each invocation produces an independent `TrackerStatus` snapshot with no persisted state between polls. It is **strictly read-only**: only `config:GetComplianceDetailsByConfigRule`, `config:DescribeComplianceByConfigRule`, `config:DescribeConfigRules`, and `sts:AssumeRole` are called.

The module follows the established AcquireKit pattern: **schema → components → orchestrator → renderer → CLI**. It produces dual output: a typed `TrackerStatus` Pydantic v2 model serialized to JSON and a Markdown dashboard rendered via Jinja2.

---

## Architecture

```mermaid
graph TD
    subgraph Inputs["Typed Inputs"]
        MP[MergePlan<br/>Module 4 output JSON]
        CFG_TABLE[Mapping Table<br/>task keywords → Config rules]
    end

    subgraph Module5["Module 5: acquirekit/agent/tools/tracker.py"]
        TM[Task_Mapper<br/>keywords → Config rules]
        CP[Config_Poller<br/>GetComplianceDetailsByConfigRule]
        BD[Blocker_Detector<br/>dependency graph analysis]
        SR[Status_Resolver<br/>compliance → TaskStatus]
        IT[Integration_Tracker<br/>orchestrator]
        DR[Dashboard_Renderer<br/>JSON + Jinja2 Markdown]
    end

    subgraph External["AWS Services (read-only)"]
        STS[STS<br/>AssumeRole]
        CONFIG[AWS Config<br/>GetComplianceDetailsByConfigRule]
    end

    subgraph Session["acquirekit/agent/session.py"]
        SM[SessionManager<br/>cross-account credentials]
    end

    subgraph Schema["acquirekit/outputs/schemas/tracker_schema.py"]
        TS[TrackerStatus<br/>Pydantic v2 model]
    end

    subgraph Outputs
        JSON[(tracker_status.json)]
        MD[(tracker_dashboard.md)]
    end

    MP --> IT
    CFG_TABLE --> TM
    IT --> TM
    IT --> CP
    IT --> BD
    IT --> SR
    IT --> DR
    SM --> STS
    CP --> SM
    SM --> CONFIG
    TM -->|mapped rules| CP
    CP -->|compliance results| SR
    BD -->|blocker status| SR
    SR -->|TaskProgress list| TS
    TS --> DR
    DR --> JSON
    DR --> MD
```

### Component Responsibilities

| Component | Role |
|-----------|------|
| `Integration_Tracker` | Top-level orchestrator: loads plan, coordinates mapping/polling/resolution, produces outputs |
| `Task_Mapper` | Maps PlanTask descriptions to AWS Config rule names via configurable keyword table |
| `Config_Poller` | Queries AWS Config compliance evaluations for mapped rules via SessionManager |
| `Blocker_Detector` | Evaluates dependency graph, identifies blocked tasks and circular dependencies |
| `Status_Resolver` | Determines TaskStatus from compliance results and blocker state |
| `Dashboard_Renderer` | Serializes TrackerStatus to JSON and renders Markdown via Jinja2 |
| `SessionManager` | Common STS AssumeRole handler (reused from `acquirekit/agent/session.py`) |
| `TrackerStatus` | Pydantic v2 output model with model_validators enforcing structural invariants |

---

## Sequence Diagrams

### Top-level Tracking Flow

```mermaid
sequenceDiagram
    participant Caller as Caller (CLI or Agent)
    participant IT as Integration_Tracker
    participant TM as Task_Mapper
    participant SM as SessionManager
    participant CP as Config_Poller
    participant BD as Blocker_Detector
    participant SR as Status_Resolver
    participant DR as Dashboard_Renderer

    Caller->>IT: track(plan_path, output_dir, live?)
    IT->>IT: load_plan(plan_path) → MergePlan
    IT->>TM: map_tasks(plan.tasks, mapping_table)
    TM-->>IT: List[TaskMapping] (task_id → rule names)

    alt --live flag
        IT->>SM: assume(role_arn, external_id)
        SM-->>IT: session ready
        IT->>CP: poll_compliance(task_mappings, session)
        CP->>SM: client("config", region)
        SM-->>CP: config_client
        loop for each mapped rule
            CP->>CP: GetComplianceDetailsByConfigRule(rule)
            Note over CP: paginate via NextToken
        end
        CP-->>IT: Dict[rule_name, ComplianceResult]
    else no --live (dry run)
        IT->>IT: empty compliance results
    end

    IT->>BD: detect_blockers(plan.tasks, task_statuses)
    BD-->>IT: blocker_map (task_id → blocking_task_ids)
    IT->>SR: resolve_statuses(task_mappings, compliance, blockers)
    SR-->>IT: List[TaskProgress]
    IT->>IT: build TrackerStatus(task_progress, summary, blockers)
    IT->>DR: render(tracker_status, output_dir)
    DR-->>IT: json_path, markdown_path
    IT-->>Caller: TrackerResult
```

### Status Resolution Flow

```mermaid
sequenceDiagram
    participant BD as Blocker_Detector
    participant SR as Status_Resolver

    Note over BD: Step 1: Evaluate blockers FIRST
    BD->>BD: Build dependency graph (networkx DiGraph)
    BD->>BD: Detect cycles (nx.simple_cycles)
    BD->>BD: For each task, check if deps are COMPLETED
    BD-->>SR: blocker_map

    Note over SR: Step 2: Resolve status per task
    loop for each task
        alt task in blocker_map (has unmet deps or in cycle)
            SR->>SR: status = BLOCKED
        else task has zero mapped rules
            SR->>SR: status = NOT_STARTED
        else all rules COMPLIANT or NOT_APPLICABLE
            SR->>SR: status = COMPLETED, set actual_completion_date
        else all rules INSUFFICIENT_DATA
            SR->>SR: status = IN_PROGRESS
        else at least one NON_COMPLIANT
            SR->>SR: status = IN_PROGRESS
        end
    end
```

---

## Components and Interfaces

### Component 1: `TrackerStatus` Schema (`acquirekit/outputs/schemas/tracker_schema.py`)

**Purpose**: The typed output contract. Enforces structural invariants via Pydantic `model_validator`.

```python
from __future__ import annotations

from datetime import date, datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, model_validator


class TaskStatus(str, Enum):
    """Current state of a tracked integration task."""
    NOT_STARTED = "NOT_STARTED"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    BLOCKED = "BLOCKED"


class ComplianceStatus(str, Enum):
    """AWS Config rule evaluation result states."""
    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


class TaskProgress(BaseModel):
    """Per-task status record within a TrackerStatus."""
    task_id: str
    phase_number: int
    description: str
    status: TaskStatus
    mapped_config_rules: list[str] = Field(default_factory=list)
    compliance_results: dict[str, ComplianceStatus] = Field(default_factory=dict)
    planned_completion_date: Optional[date] = None
    actual_completion_date: Optional[datetime] = None
    blockers: list[str] = Field(default_factory=list)


class BlockerEntry(BaseModel):
    """Top-level blocker summary entry."""
    blocked_task_id: str
    blocking_task_ids: list[str]
    reason: str


class TrackerSummary(BaseModel):
    """Aggregate progress metrics."""
    total_tasks: int
    completed: int
    in_progress: int
    not_started: int
    blocked: int
    completion_percentage: float = Field(ge=0.0, le=100.0)


class TrackerStatus(BaseModel):
    """Module 5 output — integration tracking status snapshot."""
    schema_version: str = "1.0"
    plan_id: str
    polled_at: datetime
    task_progress: list[TaskProgress]
    summary: TrackerSummary
    blockers: list[BlockerEntry] = Field(default_factory=list)
    analysis_warnings: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_count_consistency(self) -> "TrackerStatus":
        """Property 1: total_tasks == len(task_progress)."""
        if self.summary.total_tasks != len(self.task_progress):
            raise ValueError(
                f"summary.total_tasks ({self.summary.total_tasks}) != "
                f"len(task_progress) ({len(self.task_progress)})"
            )
        return self

    @model_validator(mode="after")
    def validate_partition_completeness(self) -> "TrackerStatus":
        """Property 2: status counts sum to total_tasks."""
        status_sum = (
            self.summary.completed
            + self.summary.in_progress
            + self.summary.not_started
            + self.summary.blocked
        )
        if status_sum != self.summary.total_tasks:
            raise ValueError(
                f"Status counts sum ({status_sum}) != "
                f"total_tasks ({self.summary.total_tasks})"
            )
        return self

    @model_validator(mode="after")
    def validate_percentage_accuracy(self) -> "TrackerStatus":
        """Property 3: completion_percentage formula."""
        if self.summary.total_tasks == 0:
            expected = 0.0
        else:
            expected = (self.summary.completed / self.summary.total_tasks) * 100
        if abs(self.summary.completion_percentage - expected) > 0.01:
            raise ValueError(
                f"completion_percentage ({self.summary.completion_percentage}) != "
                f"expected ({expected})"
            )
        return self
```

### Component 2: `Task_Mapper` (`acquirekit/agent/tools/tracker.py`)

**Purpose**: Maps PlanTask descriptions to AWS Config rule names based on keyword matching against a configurable mapping table.

```python
from pathlib import Path
from typing import Any


# Default mapping table — used when external file is missing or malformed
DEFAULT_MAPPING_TABLE: dict[str, list[str]] = {
    "security group": [
        "restricted-ssh",
        "restricted-common-ports",
        "vpc-sg-open-only-to-authorized-ports",
    ],
    "iam policy": [
        "iam-policy-no-statements-with-admin-access",
        "iam-user-no-policies-check",
        "iam-root-access-key-check",
    ],
    "encryption": [
        "encrypted-volumes",
        "rds-storage-encrypted",
        "s3-bucket-server-side-encryption-enabled",
    ],
    "vpc peering": [
        "vpc-peering-dns-resolution-check",
    ],
    "cidr": [
        "subnet-auto-assign-public-ip-disabled",
    ],
    "tagging": [
        "required-tags",
    ],
    "logging": [
        "cloud-trail-cloud-watch-logs-enabled",
        "s3-bucket-logging-enabled",
        "elb-logging-enabled",
    ],
}


class TaskMapping(BaseModel):
    """Result of mapping a single PlanTask to Config rules."""
    task_id: str
    phase_number: int
    description: str
    owner: str
    priority: str
    dependencies: list[str]
    mapped_config_rules: list[str]


class TaskMapper:
    """Maps MergePlan tasks to AWS Config rule names."""

    def __init__(self, mapping_table_path: Path | None = None) -> None:
        """Initialize with optional external mapping table.

        Args:
            mapping_table_path: Path to JSON mapping table file.
                Falls back to DEFAULT_MAPPING_TABLE if missing/malformed.
        """
        ...

    def load_mapping_table(self, path: Path) -> dict[str, list[str]]:
        """Load mapping table from JSON file with fallback.

        Returns DEFAULT_MAPPING_TABLE and logs warning on any error.
        """
        ...

    def map_tasks(self, tasks: list[dict[str, Any]]) -> list[TaskMapping]:
        """Map all plan tasks to Config rules.

        For each task, scans the description for keywords in the mapping
        table. A task may match zero or more keywords, accumulating all
        associated Config rule names (deduplicated).

        Args:
            tasks: List of task dicts extracted from MergePlan with keys:
                task_id, description, owner, priority, dependencies, phase_number.

        Returns:
            List of TaskMapping objects, one per input task.
        """
        ...

    def _match_keywords(self, description: str) -> list[str]:
        """Return deduplicated Config rule names matching description keywords.

        Matching is case-insensitive substring search against the mapping
        table keys.
        """
        ...
```

### Component 3: `Config_Poller` (`acquirekit/agent/tools/tracker.py`)

**Purpose**: Queries AWS Config compliance evaluations for mapped rules. Handles pagination, fault tolerance, and compliance status interpretation.

```python
from dataclasses import dataclass

from acquirekit.agent.session import SessionManager


@dataclass
class ComplianceResult:
    """Result of polling a single Config rule."""
    rule_name: str
    status: ComplianceStatus
    non_compliant_resources: list[str]
    error: str | None = None


class ConfigPoller:
    """Polls AWS Config for compliance evaluations."""

    def __init__(self, session: SessionManager, region: str = "us-east-1") -> None:
        """Initialize with a SessionManager for cross-account access.

        Args:
            session: Assumed SessionManager with read-only access.
            region: AWS region for Config API calls.
        """
        ...

    def poll_compliance(
        self, task_mappings: list[TaskMapping]
    ) -> dict[str, ComplianceResult]:
        """Poll compliance for all unique Config rules across all tasks.

        Deduplicates rule names across tasks before polling. For each rule:
        - Calls GetComplianceDetailsByConfigRule with pagination
        - Interprets results per the compliance status rules
        - Catches and logs NoSuchConfigRuleException, AccessDeniedException
        - Returns partial results on individual rule failures

        Returns:
            Dict mapping rule_name → ComplianceResult.
        """
        ...

    def _poll_single_rule(self, rule_name: str) -> ComplianceResult:
        """Poll a single Config rule with full pagination.

        Handles:
        - COMPLIANT: all resources pass → status=COMPLIANT
        - NON_COMPLIANT: any resource fails → status=NON_COMPLIANT
        - NOT_APPLICABLE: rule has no applicable resources → COMPLIANT equivalent
        - INSUFFICIENT_DATA: evaluations pending → status=INSUFFICIENT_DATA

        Catches:
        - NoSuchConfigRuleException → logs warning, returns error result
        - AccessDeniedException → logs warning, returns error result
        - Other ClientError → logs warning, returns error result

        Never raises. Always returns a ComplianceResult.
        """
        ...

    def _interpret_evaluations(
        self, evaluations: list[dict]
    ) -> tuple[ComplianceStatus, list[str]]:
        """Interpret a list of evaluation results into a single status.

        Rules:
        - If any NON_COMPLIANT → NON_COMPLIANT (collect resource IDs)
        - If all COMPLIANT or NOT_APPLICABLE → COMPLIANT
        - If any INSUFFICIENT_DATA (and none NON_COMPLIANT) → INSUFFICIENT_DATA
        - If empty list → NOT_APPLICABLE (no resources to evaluate)
        """
        ...
```

### Component 4: `Blocker_Detector` (`acquirekit/agent/tools/tracker.py`)

**Purpose**: Evaluates the dependency graph to identify blocked tasks. Runs BEFORE status resolution so that dependency-blocked tasks are never marked IN_PROGRESS or COMPLETED.

```python
import networkx as nx


@dataclass
class BlockerInfo:
    """Blocker information for a single task."""
    blocked_task_id: str
    blocking_task_ids: list[str]
    reason: str


class BlockerDetector:
    """Detects blocked tasks from dependency graph analysis."""

    def __init__(self) -> None: ...

    def detect_blockers(
        self,
        task_mappings: list[TaskMapping],
        completed_task_ids: set[str],
    ) -> dict[str, BlockerInfo]:
        """Identify all blocked tasks.

        Algorithm:
        1. Build a networkx DiGraph: edge from dependency → dependent task
        2. Detect cycles via nx.simple_cycles()
        3. For each task not in a cycle: check if ALL dependency task_ids
           are in completed_task_ids
        4. Tasks with unmet deps → BLOCKED

        Args:
            task_mappings: All tasks with their dependency lists.
            completed_task_ids: Set of task_ids whose compliance is fully satisfied.

        Returns:
            Dict mapping blocked_task_id → BlockerInfo.
        """
        ...

    def _build_dependency_graph(
        self, task_mappings: list[TaskMapping]
    ) -> nx.DiGraph:
        """Build directed graph from task dependencies.

        Nodes are task_ids. Edge A→B means "B depends on A" (A must
        complete before B can start).
        """
        ...

    def _detect_cycles(self, graph: nx.DiGraph) -> list[list[str]]:
        """Return all simple cycles in the dependency graph."""
        ...
```

### Component 5: `Status_Resolver` (`acquirekit/agent/tools/tracker.py`)

**Purpose**: Assigns deterministic TaskStatus to each task based on compliance results and blocker state. Blocker detection runs first; the resolver never overrides a BLOCKED status.

```python
class StatusResolver:
    """Determines TaskStatus from compliance and blocker state."""

    def resolve_statuses(
        self,
        task_mappings: list[TaskMapping],
        compliance_results: dict[str, ComplianceResult],
        blocker_map: dict[str, BlockerInfo],
    ) -> list[TaskProgress]:
        """Resolve status for all tasks.

        Status determination order (first match wins):
        1. If task_id in blocker_map → BLOCKED
        2. If task has zero mapped_config_rules → NOT_STARTED
        3. If all mapped rules have error (inaccessible) → NOT_STARTED
        4. If all accessible rules are COMPLIANT/NOT_APPLICABLE → COMPLETED
        5. If all accessible rules are INSUFFICIENT_DATA → IN_PROGRESS
        6. Otherwise (at least one NON_COMPLIANT) → IN_PROGRESS

        Args:
            task_mappings: Tasks with their mapped Config rules.
            compliance_results: Polling results per rule name.
            blocker_map: Blocked task_ids from BlockerDetector.

        Returns:
            List of TaskProgress entries, one per task.
        """
        ...

    def _resolve_single_task(
        self,
        mapping: TaskMapping,
        compliance_results: dict[str, ComplianceResult],
        blocker_map: dict[str, BlockerInfo],
    ) -> TaskProgress:
        """Resolve status for a single task. Pure function — no side effects."""
        ...
```

### Component 6: `Dashboard_Renderer` (`acquirekit/agent/tools/tracker.py`)

**Purpose**: Serializes TrackerStatus to JSON and renders a Markdown dashboard via Jinja2 template.

```python
from pathlib import Path

from jinja2 import Environment, FileSystemLoader


class DashboardRenderer:
    """Renders TrackerStatus to JSON and Markdown."""

    def __init__(self, template_dir: Path | None = None) -> None:
        """Initialize with Jinja2 template directory.

        Defaults to acquirekit/outputs/templates/ if not specified.
        """
        ...

    def render(
        self, status: TrackerStatus, output_dir: Path
    ) -> tuple[Path, Path]:
        """Produce both JSON and Markdown outputs.

        Args:
            status: The TrackerStatus to render.
            output_dir: Directory to write output files.

        Returns:
            Tuple of (json_path, markdown_path).
        """
        ...

    def _render_json(self, status: TrackerStatus, output_dir: Path) -> Path:
        """Serialize to JSON using model_dump_json(indent=2)."""
        ...

    def _render_markdown(self, status: TrackerStatus, output_dir: Path) -> Path:
        """Render Markdown via Jinja2 template.

        Template sections:
        - Executive summary: completion %, counts by status, poll timestamp
        - Per-phase task tables: status, mapped rules, compliance state
        - Blockers section: blocked tasks with dependencies and actions
        - Timeline section: planned vs actual completion dates
        - Completion banner (when all tasks COMPLETED)
        """
        ...
```

### Component 7: `Integration_Tracker` Orchestrator (`acquirekit/agent/tools/tracker.py`)

**Purpose**: Top-level orchestrator. Loads the MergePlan, coordinates all components, builds the TrackerStatus, and invokes rendering.

```python
from pathlib import Path
from typing import Optional

from pydantic import BaseModel

from acquirekit.agent.session import SessionManager


class TrackerRequest(BaseModel):
    """Input contract for integration tracking."""
    plan_path: Path
    output_dir: Path = Path("./outputs")
    live: bool = False
    role_arn: Optional[str] = None
    external_id: Optional[str] = None
    region: str = "us-east-1"
    mapping_table_path: Optional[Path] = None


class TrackerResult(BaseModel):
    """Output of a successful tracking run."""
    tracker_status: TrackerStatus
    json_path: str
    markdown_path: str


class IntegrationTracker:
    """Module 5 orchestrator."""

    def __init__(self, session: SessionManager | None = None) -> None:
        """Initialize tracker.

        Args:
            session: Optional pre-configured SessionManager.
                Created internally when --live and credentials provided.
        """
        ...

    def track(self, request: TrackerRequest) -> TrackerResult:
        """Execute the full tracking pipeline.

        Steps:
        1. Load and validate MergePlan from plan_path
        2. Extract tasks (task_id, description, owner, priority, deps, phase)
        3. Map tasks to Config rules via TaskMapper
        4. If live: assume role, poll compliance via ConfigPoller
        5. Determine which tasks have all rules satisfied (pre-blocker)
        6. Detect blockers via BlockerDetector
        7. Resolve statuses via StatusResolver
        8. Build TrackerStatus with summary and validators
        9. Render JSON + Markdown via DashboardRenderer
        10. Return TrackerResult

        Raises:
            FileNotFoundError: If plan_path does not exist.
            ValidationError: If MergePlan JSON fails Pydantic validation.
            STSAssumeRoleError: If cross-account access fails (--live only).
        """
        ...

    def _load_plan(self, plan_path: Path) -> "MergePlan":
        """Load and validate MergePlan from JSON file."""
        ...

    def _extract_tasks(self, plan: "MergePlan") -> list[dict]:
        """Extract tracking-relevant fields from MergePlan tasks.

        Returns list of dicts with keys: task_id, description, owner,
        priority, dependencies, phase_number.
        """
        ...

    def _build_summary(
        self, task_progress: list[TaskProgress]
    ) -> TrackerSummary:
        """Compute summary metrics from task progress list."""
        ...
```

---

## Task-to-Config Mapping Table Design

The mapping table associates task description keywords with AWS Config rule names. It is stored as a JSON file at a configurable path (default: `acquirekit/baselines/tracker_mapping.json`).

### Schema

```json
{
  "mappings": {
    "<keyword>": ["<config-rule-name-1>", "<config-rule-name-2>"]
  },
  "version": "1.0"
}
```

### Default Mapping (Built-in Fallback)

| Keyword | Config Rules |
|---------|-------------|
| `security group` | `restricted-ssh`, `restricted-common-ports`, `vpc-sg-open-only-to-authorized-ports` |
| `iam policy` | `iam-policy-no-statements-with-admin-access`, `iam-user-no-policies-check`, `iam-root-access-key-check` |
| `encryption` | `encrypted-volumes`, `rds-storage-encrypted`, `s3-bucket-server-side-encryption-enabled` |
| `vpc peering` | `vpc-peering-dns-resolution-check` |
| `cidr` | `subnet-auto-assign-public-ip-disabled` |
| `tagging` | `required-tags` |
| `logging` | `cloud-trail-cloud-watch-logs-enabled`, `s3-bucket-logging-enabled`, `elb-logging-enabled` |

### Matching Algorithm

1. Normalize task description to lowercase
2. For each keyword in the mapping table, check if keyword is a substring of the description
3. Collect all Config rule names from matching keywords
4. Deduplicate the rule list
5. Return the deduplicated list (may be empty if no keywords match)

---

## Status Resolution Algorithm

The status resolver uses a priority-ordered decision tree. **Blocker detection always runs first.**

```
For each task T in the MergePlan:

  1. IF T.task_id is in blocker_map (unmet deps or in cycle):
     → status = BLOCKED
     → blockers = list of unmet dependency task_ids

  2. ELSE IF T has zero mapped Config rules:
     → status = NOT_STARTED

  3. ELSE IF all mapped rules returned errors (inaccessible):
     → status = NOT_STARTED
     → add warning to analysis_warnings

  4. ELSE IF all accessible rules have status COMPLIANT or NOT_APPLICABLE:
     → status = COMPLETED
     → actual_completion_date = current UTC timestamp

  5. ELSE IF all accessible rules have status INSUFFICIENT_DATA:
     → status = IN_PROGRESS

  6. ELSE (at least one NON_COMPLIANT among accessible rules):
     → status = IN_PROGRESS
```

### Key Invariants

- A task with unmet dependencies is NEVER assigned COMPLETED or IN_PROGRESS
- A task with all rules inaccessible is NEVER assigned COMPLETED
- The same inputs always produce the same outputs (deterministic)
- Blocker evaluation is a prerequisite to status resolution

---

## Blocker Detection Algorithm

```
Input: task_mappings (list of tasks with dependencies), compliance_results
Output: blocker_map (dict: task_id → BlockerInfo)

1. Build directed graph G:
   - Node for each task_id
   - Edge dep_id → task_id for each dependency

2. Detect cycles:
   cycles = nx.simple_cycles(G)
   For each cycle:
     For each task_id in cycle:
       blocker_map[task_id] = BlockerInfo(
         blocking_task_ids=[other tasks in cycle],
         reason="Circular dependency detected"
       )

3. Determine which tasks are "satisfied" (for dependency checking):
   For each task not in a cycle:
     If task has zero mapped rules → NOT satisfied (NOT_STARTED)
     If all rules COMPLIANT/NOT_APPLICABLE → satisfied
     Otherwise → NOT satisfied

4. Check dependencies (non-cycle tasks only):
   For each task T not already in blocker_map:
     unmet = [dep_id for dep_id in T.dependencies if dep_id not satisfied]
     If unmet is non-empty:
       blocker_map[T.task_id] = BlockerInfo(
         blocking_task_ids=unmet,
         reason=f"Depends on incomplete tasks: {unmet}"
       )

Return blocker_map
```

---

## Error Handling Strategy

Module 5 follows the AcquireKit principle: **partial results with warnings are preferred over no results**. The only fatal errors are plan loading failures and STS authentication failures.

### Error Classification

| Error Type | Behavior | Fatal? |
|-----------|----------|--------|
| Plan file not found | Raise `FileNotFoundError` with path | Yes |
| Plan Pydantic validation failure | Raise `ValidationError` with field paths | Yes |
| STS AssumeRole failure | Raise `STSAssumeRoleError` with role ARN and error code | Yes |
| Config rule not found (`NoSuchConfigRuleException`) | Log warning, skip rule, continue | No |
| Access denied for rule (`AccessDeniedException`) | Log warning, mark rule unevaluable, continue | No |
| Config service unavailable | Log warning, all tasks → NOT_STARTED with warnings | No |
| Throttling on Config API | Handled by SessionManager retry config (5 attempts, standard mode) | No |
| Mapping table file missing/malformed | Log warning, use built-in default | No |
| Circular dependency in plan | Log warning, mark cycle tasks BLOCKED | No |

### Warning Propagation

Non-fatal errors are captured in `TrackerStatus.analysis_warnings` as human-readable strings:

```python
# Examples of warning messages:
"AWS Config rule 'restricted-ssh' does not exist in account 123456789012"
"Access denied for rule 'required-tags' — check AcquireKitReadOnlyRole permissions"
"AWS Config is not enabled in the acquired account — all tasks defaulted to NOT_STARTED"
"Circular dependency detected among tasks: T-001, T-003, T-005"
"Mapping table at /path/to/mapping.json is malformed — using built-in defaults"
```

---

## CLI Interface

```
python -m acquirekit.agent.tools.tracker --plan <path> [options]

Required:
  --plan PATH          Path to MergePlan JSON file produced by Module 4

Optional:
  --output-dir PATH    Output directory (default: $ACQUIREKIT_OUTPUT_PATH or ./outputs)
  --live               Poll AWS Config for real compliance evaluations
  --role-arn ARN       Cross-account role ARN (required with --live)
  --external-id ID     ExternalId for role assumption (required with --live)
  --region REGION      AWS region for Config API (default: us-east-1)
  --mapping-table PATH Path to custom mapping table JSON

Behavior:
  Without --live: produces a dry-run snapshot (all tasks NOT_STARTED, no AWS calls)
  With --live: assumes role, polls Config, produces real status snapshot

Exit codes:
  0: Success
  1: Plan file not found or validation error
  2: STS authentication failure (--live only)
```

---

## Data Flow Summary

```
MergePlan JSON (Module 4 output)
    │
    ▼
┌─────────────────────────┐
│  Integration_Tracker    │
│  (orchestrator)         │
│                         │
│  1. Load + validate     │
│  2. Extract tasks       │
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│  Task_Mapper            │
│  keyword → rules        │
└────────────┬────────────┘
             │ TaskMapping[]
             ▼
┌─────────────────────────┐     ┌──────────────────┐
│  Config_Poller          │────▶│  AWS Config API  │
│  (if --live)            │◀────│  (read-only)     │
└────────────┬────────────┘     └──────────────────┘
             │ ComplianceResult{}
             ▼
┌─────────────────────────┐
│  Blocker_Detector       │
│  (runs FIRST)           │
└────────────┬────────────┘
             │ blocker_map{}
             ▼
┌─────────────────────────┐
│  Status_Resolver        │
│  (deterministic)        │
└────────────┬────────────┘
             │ TaskProgress[]
             ▼
┌─────────────────────────┐
│  TrackerStatus          │
│  (Pydantic validated)   │
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│  Dashboard_Renderer     │
│  JSON + Jinja2 Markdown │
└────────────┬────────────┘
             │
             ▼
    tracker_status.json + tracker_dashboard.md
```

---

## File Locations

| Artifact | Path |
|----------|------|
| Module source | `acquirekit/agent/tools/tracker.py` |
| Schema | `acquirekit/outputs/schemas/tracker_schema.py` |
| Jinja2 template | `acquirekit/outputs/templates/tracker_template.md` |
| Default mapping table | `acquirekit/baselines/tracker_mapping.json` |
| Unit tests | `tests/unit/test_tracker.py` |
| Property tests | `tests/unit/test_tracker_properties.py` |
| Output JSON | `outputs/tracker_status.json` |
| Output Markdown | `outputs/tracker_dashboard.md` |

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Count Consistency

*For any* valid `TrackerStatus` produced by the Integration Tracker, `summary.total_tasks` SHALL equal the number of `TaskProgress` entries in the `task_progress` list.

**Validates: Requirements 6.6, 12.1**

### Property 2: Partition Completeness

*For any* valid `TrackerStatus`, the sum of `summary.completed + summary.in_progress + summary.not_started + summary.blocked` SHALL equal `summary.total_tasks`. Every task is in exactly one status category.

**Validates: Requirements 6.7, 12.2**

### Property 3: Percentage Accuracy

*For any* valid `TrackerStatus`, `summary.completion_percentage` SHALL equal `(summary.completed / summary.total_tasks) * 100` when `summary.total_tasks > 0`, and `0.0` when `summary.total_tasks == 0`.

**Validates: Requirements 6.8, 12.3, 12.10**

### Property 4: Referential Integrity

*For any* valid `TrackerStatus` produced from a `MergePlan`, every `task_id` in the `task_progress` list SHALL correspond to a `task_id` that exists in the source MergePlan. No phantom tasks are introduced.

**Validates: Requirements 1.4, 12.4**

### Property 5: Task ID Uniqueness

*For any* valid `TrackerStatus`, no two `TaskProgress` entries SHALL share the same `task_id`. Each plan task appears exactly once in the output.

**Validates: Requirements 12.5**

### Property 6: Blocker Validity

*For any* valid `TrackerStatus`, every task with status `BLOCKED` SHALL have a non-empty `blockers` list, and every task_id referenced in that blockers list SHALL itself not be in `COMPLETED` status. Conversely, no task with status other than `BLOCKED` shall have a non-empty blockers list.

**Validates: Requirements 5.1, 5.5, 12.6**

### Property 7: Completion Correctness

*For any* valid `TrackerStatus`, every task with status `COMPLETED` SHALL have all its `mapped_config_rules` with compliance results of either `COMPLIANT` or `NOT_APPLICABLE`. A task with any `NON_COMPLIANT` or `INSUFFICIENT_DATA` rule can never be `COMPLETED`.

**Validates: Requirements 4.1, 12.7**

### Property 8: Serialization Round Trip

*For any* valid `TrackerStatus`, serializing to JSON via `model_dump_json()` and then deserializing back via `TrackerStatus.model_validate_json()` SHALL produce an equivalent object.

**Validates: Requirements 6.10, 12.8**

### Property 9: Dependency Enforcement

*For any* valid `TrackerStatus`, no task whose dependency tasks are not all in `COMPLETED` status SHALL itself have status `COMPLETED`. Blocked tasks flow downward — if A depends on B and B is not COMPLETED, A cannot be COMPLETED.

**Validates: Requirements 5.5, 12.9**

### Property 10: Status Determinism

*For any* given `MergePlan` and set of `ComplianceResult` values, invoking the status resolution pipeline multiple times SHALL produce identical `TaskProgress` assignments (excluding the `polled_at` timestamp). The system is a pure function of its inputs.

**Validates: Requirements 4.6, 11.4**

### Property 11: Fault Tolerance Partial Results

*For any* set of Config polling errors (rule not found, access denied, service unavailable), the Integration Tracker SHALL still produce a valid `TrackerStatus` with appropriate `analysis_warnings`. Individual rule failures never prevent output generation.

**Validates: Requirements 9.1, 9.5, 9.7**

### Property 12: Mapping Determinism

*For any* task description and mapping table, the `Task_Mapper` SHALL produce the same set of Config rule names on every invocation. The mapping is a pure function of (description, mapping_table) with no randomness or external state.

**Validates: Requirements 2.1, 2.4**
