# Design Document: Module 4 — Merge Plan Generation

## Overview

Module 4 (Merge Plan Generation) is a Phase 2 deliverable for AcquireKit. It synthesizes findings from Modules 1–3 — the `EnvironmentInventory`, `ConflictReport`, and optionally the `SecurityScorecard` — into a phased integration roadmap using Claude Sonnet on Amazon Bedrock. The output is a typed `MergePlan` Pydantic v2 model that captures phases, tasks with dependencies, ownership assignments, effort estimates, risk factors, and success criteria. The module also produces a dependency graph visualization (Mermaid/DOT) via networkx and renders the plan as both JSON and Markdown.

Module 4 is **strictly read-only**: it never modifies any AWS resource. Its only external call is `bedrock:InvokeModel` to generate the integration plan via Claude.

The module follows the established AcquireKit pattern: **schema → components → orchestrator → renderer → CLI**. It is dual-invocable as an AgentCore Gateway Lambda target and as a standalone CLI (`python -m acquirekit.agent.tools.merge_plan`).

---

## Architecture

```mermaid
graph TD
    subgraph Inputs["Typed inputs (Pydantic models)"]
        INV[EnvironmentInventory<br/>Module 1 output]
        CR[ConflictReport<br/>Module 3 output]
        SC[SecurityScorecard<br/>Module 2 output — optional]
    end

    subgraph Module4["Module 4: acquirekit/agent/tools/merge_plan.py"]
        PA[Prompt_Assembler<br/>Jinja2 template + input summaries]
        GEN[MergePlan_Generator<br/>orchestrator]
        SV[Schema_Validator<br/>Pydantic model_validator]
        GR[Graph_Renderer<br/>networkx → Mermaid/DOT]
        RR[Report_Renderer<br/>JSON + Jinja2 Markdown]
    end

    subgraph External["External Service"]
        BR[Amazon Bedrock<br/>Claude Sonnet]
    end

    subgraph Schema["acquirekit/outputs/schemas/merge_plan_schema.py"]
        MP[MergePlan]
    end

    subgraph Outputs
        JSON[(merge_plan.json)]
        MD[(merge_plan.md)]
        MERM[(dependency_graph.mmd)]
        DOT[(dependency_graph.dot)]
    end

    INV --> PA
    CR --> PA
    SC -.->|optional| PA
    PA --> GEN
    GEN -->|prompt| BR
    BR -->|JSON response| GEN
    GEN --> SV
    SV -->|valid| MP
    SV -.->|invalid + feedback| GEN
    MP --> GR
    MP --> RR
    GR --> MERM
    GR --> DOT
    RR --> JSON
    RR --> MD
    RR -.->|embeds| MERM

```

### Component responsibilities at a glance

| Component | Role |
|-----------|------|
| `Prompt_Assembler` | Loads the Jinja2 template, summarizes inputs, injects the MergePlan JSON schema and prioritization rules into the prompt |
| `MergePlan_Generator` | Orchestrates: validates inputs → assembles prompt → invokes Bedrock → validates response → retries with feedback → produces outputs |
| `Schema_Validator` | Validates Claude's JSON response against the `MergePlan` Pydantic model; provides structured error feedback for retries |
| `Graph_Renderer` | Builds a networkx DiGraph from the MergePlan task dependencies; exports as Mermaid and DOT |
| `Report_Renderer` | Serializes MergePlan to JSON (`model_dump_json`) and renders Markdown via Jinja2 template |
| `MergePlan` (Pydantic model) | The typed output contract with `model_validator` enforcing referential integrity and topological ordering |

---

## Sequence Diagrams

### Top-level generation flow

```mermaid
sequenceDiagram
    participant Caller as Caller (Agent or CLI)
    participant Gen as MergePlan_Generator
    participant PA as Prompt_Assembler
    participant BR as Amazon Bedrock
    participant SV as Schema_Validator
    participant GR as Graph_Renderer
    participant RR as Report_Renderer

    Caller->>Gen: generate(inventory, conflicts, scorecard?)
    Gen->>Gen: validate inputs (Pydantic)
    Gen->>PA: assemble(inventory, conflicts, scorecard?)
    PA-->>Gen: prompt_string

    loop up to 3 attempts
        Gen->>BR: InvokeModel(prompt)
        BR-->>Gen: raw JSON response
        Gen->>SV: validate(raw_json)
        alt valid MergePlan
            SV-->>Gen: MergePlan instance
        else invalid (JSON parse or Pydantic)
            SV-->>Gen: validation errors
            Gen->>PA: assemble_retry(prompt, errors, attempt_number)
            PA-->>Gen: enriched prompt with error feedback
        end
    end

    Gen->>GR: build_graph(merge_plan)
    GR-->>Gen: mermaid_str, dot_str
    Gen->>RR: render(merge_plan, mermaid_str)
    RR-->>Gen: json_path, markdown_path
    Gen-->>Caller: MergePlanResult
```


### Retry mechanism with error feedback injection

```mermaid
sequenceDiagram
    participant Gen as MergePlan_Generator
    participant BR as Bedrock
    participant SV as Schema_Validator

    Note over Gen: Attempt 1
    Gen->>BR: InvokeModel(base_prompt)
    BR-->>Gen: response_1 (invalid JSON)
    Gen->>SV: validate(response_1)
    SV-->>Gen: JSONDecodeError at position 42

    Note over Gen: Attempt 2 — inject parse error
    Gen->>BR: InvokeModel(base_prompt + error_feedback_1)
    BR-->>Gen: response_2 (valid JSON, fails Pydantic)
    Gen->>SV: validate(response_2)
    SV-->>Gen: ValidationError [task_id 'T99' in dependencies not found]

    Note over Gen: Attempt 3 — inject Pydantic errors
    Gen->>BR: InvokeModel(base_prompt + error_feedback_2)
    BR-->>Gen: response_3 (valid MergePlan)
    Gen->>SV: validate(response_3)
    SV-->>Gen: MergePlan ✓
```

---

## Components and Interfaces

### Component 1: `MergePlan_Generator` (`acquirekit/agent/tools/merge_plan.py`)

**Purpose**: Top-level orchestrator. Validates inputs, coordinates prompt assembly, drives the Bedrock invoke-validate-retry loop, and produces all outputs.

**Interface**:
```python
from pydantic import BaseModel
from pathlib import Path

from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.conflict_schema import ConflictReport
from acquirekit.outputs.schemas.merge_plan_schema import MergePlan


class MergePlanRequest(BaseModel):
    """Input contract for merge plan generation."""
    inventory: EnvironmentInventory
    conflict_report: ConflictReport
    scorecard: "SecurityScorecard | None" = None
    output_dir: str = "./outputs"
    max_retries: int = 2  # 3 total attempts


class MergePlanResult(BaseModel):
    """Output of a successful merge plan generation."""
    merge_plan: MergePlan
    json_path: str
    markdown_path: str
    mermaid_path: str
    dot_path: str
    attempts_used: int
    duration_seconds: float


class MergePlanGenerator:
    """Orchestrator for Module 4 merge plan generation."""

    def __init__(
        self,
        session: "SessionManager",
        model_id: str = "anthropic.claude-sonnet-4-20250514",
        region: str = "us-east-1",
    ) -> None: ...

    def generate(self, request: MergePlanRequest) -> MergePlanResult:
        """Execute the full generation pipeline.

        Raises:
            ValidationError: If required inputs fail Pydantic validation.
            MergePlanGenerationError: If all retry attempts are exhausted.
        """
        ...
```


**Responsibilities**:
- Validate `EnvironmentInventory` and `ConflictReport` against Pydantic schemas before any Bedrock call.
- If `SecurityScorecard` is provided but invalid, log a warning and proceed without it (graceful degradation).
- Coordinate the prompt assembly → invoke → validate → retry loop (max 3 total attempts).
- On retry, inject the previous validation errors into the prompt so Claude can self-correct.
- Use exponential backoff for `ThrottlingException` responses from Bedrock.
- Count `ModelErrorException`, `ServiceException`, and timeouts as failed attempts.
- On success, produce all output artifacts via `Graph_Renderer` and `Report_Renderer`.
- Never call any AWS API other than `bedrock:InvokeModel`.
- Never log the full prompt or response (security constraint).

---

### Component 2: `Prompt_Assembler` (`acquirekit/agent/tools/merge_plan.py`)

**Purpose**: Composes the Claude prompt from the Jinja2 template and summarized input data. Produces a deterministic prompt for the same inputs.

**Interface**:
```python
from pathlib import Path


class PromptAssembler:
    """Assembles the Claude prompt from inputs and template."""

    def __init__(
        self,
        template_path: Path = Path("acquirekit/agent/prompts/merge_plan_prompt.txt"),
    ) -> None: ...

    def assemble(
        self,
        inventory: EnvironmentInventory,
        conflict_report: ConflictReport,
        scorecard: "SecurityScorecard | None" = None,
    ) -> str:
        """Produce the base prompt string. Deterministic for same inputs."""
        ...

    def assemble_retry(
        self,
        base_prompt: str,
        errors: list[str],
        attempt_number: int,
    ) -> str:
        """Inject error feedback into the prompt for a retry attempt.

        Each successive retry uses increasingly explicit error descriptions
        and instructions to fix the specific validation failures.
        """
        ...

    def _summarize_inventory(self, inventory: EnvironmentInventory) -> str:
        """Produce inventory summary: resource count, types, regions, VPCs, IAM roles."""
        ...

    def _summarize_conflicts(self, conflict_report: ConflictReport) -> str:
        """Produce conflict summary: total, by type, by severity, descriptions + resolutions."""
        ...

    def _summarize_scorecard(self, scorecard: "SecurityScorecard") -> str:
        """Produce scorecard summary: security gaps, compliance findings, severity ratings."""
        ...

    def _get_schema_spec(self) -> str:
        """Return the MergePlan JSON schema specification for inclusion in the prompt."""
        ...
```


**Prompt Assembly Strategy**:

The prompt sent to Claude contains:
1. **System context**: Role as AWS infrastructure architect planning an M&A integration.
2. **Inventory summary**: Total resource count, breakdown by resource type, list of regions, VPC count, IAM role count.
3. **Conflict summary**: Total conflicts, conflicts by type (CIDR_OVERLAP, NAMING_COLLISION, etc.), by severity, and each conflict's full description + recommended resolution.
4. **Scorecard summary** (when available): Security gap count, compliance status, findings by severity.
5. **Prioritization rules**: (1) security-critical gaps, (2) blocking conflicts, (3) compliance requirements, (4) operational efficiency.
6. **Quick win criteria**: Tasks with effort ≤ 8 hours addressing HIGH/CRITICAL findings → `is_quick_win = True`.
7. **MergePlan JSON schema**: Full Pydantic model schema so Claude knows the exact output structure (field names, types, enums, constraints).
8. **Output instruction**: "Respond with valid JSON only, conforming exactly to the schema above."

**Determinism**: The assembler sorts all collections before inclusion (conflicts by id, resources by type) so the same inputs always produce the same prompt string.

**Error feedback injection** (retries):
- Attempt 2: Prepend `"## Previous Attempt Failed\n{error_message}\nPlease fix the following issues..."`.
- Attempt 3: More explicit — include the exact field paths and expected types/constraints.

---

### Component 3: `Schema_Validator` (`acquirekit/outputs/schemas/merge_plan_schema.py`)

**Purpose**: The `MergePlan` Pydantic v2 model with `model_validator(mode="after")` that enforces structural invariants. Also used by the generator to validate Claude's raw JSON response and extract structured error feedback.

**Interface**:
```python
import json
from pydantic import ValidationError
from acquirekit.outputs.schemas.merge_plan_schema import MergePlan


def validate_response(raw_json: str) -> MergePlan | list[str]:
    """Validate Claude's response against the MergePlan schema.

    Returns:
        MergePlan instance if valid, or a list of human-readable error
        strings suitable for injection into the retry prompt.
    """
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as e:
        return [f"JSON parse error: {e}"]

    try:
        return MergePlan.model_validate(data)
    except ValidationError as e:
        return [
            f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
            for err in e.errors()
        ]
```

**Validation rules enforced by `model_validator`**:
1. **Referential integrity**: Every `task_id` in any `dependencies` list exists as a task in the plan.
2. **Topological ordering**: Every dependency reference points to a task in an earlier or equal phase.
3. **Quick win consistency**: Every `task_id` in `quick_wins` corresponds to a task with `is_quick_win=True`.
4. **Aggregate consistency**: `total_estimated_weeks` == sum of all phase durations.
5. **Task ID uniqueness**: No duplicate `task_id` values across the entire plan.

---

### Component 4: `Graph_Renderer` (`acquirekit/agent/tools/merge_plan.py`)

**Purpose**: Builds a networkx directed graph from MergePlan task dependencies and exports it as Mermaid and DOT format strings. Used **exclusively for visualization** — not for dependency enforcement or validation.

**Interface**:
```python
import networkx as nx
from acquirekit.outputs.schemas.merge_plan_schema import MergePlan


class GraphRenderer:
    """Builds and exports the task dependency graph."""

    def build_graph(self, plan: MergePlan) -> nx.DiGraph:
        """Build a directed graph where nodes are tasks and edges are dependencies.

        Each node carries attributes:
            - task_id: str
            - owner: str (acquired_team | parent_team | both)
            - effort_hours: float
            - phase_number: int
            - is_quick_win: bool

        Each edge (u, v) represents "task v depends on task u".
        """
        ...

    def export_mermaid(self, graph: nx.DiGraph) -> str:
        """Export the graph as a Mermaid diagram string.

        Nodes are color-coded by phase_number. Quick wins are highlighted.
        Format: flowchart TD with subgraphs per phase.
        """
        ...

    def export_dot(self, graph: nx.DiGraph) -> str:
        """Export the graph as a DOT format string.

        Nodes are grouped into clusters by phase_number.
        Node shapes indicate owner type; colors indicate phase.
        """
        ...
```

**Graph construction approach**:
- One node per `PlanTask`, identified by `task_id`.
- One directed edge per dependency: `(dependency_task_id → dependent_task_id)`.
- Node attributes: `owner`, `effort_hours`, `phase_number`, `is_quick_win`.
- If the plan has zero dependencies, the graph has all nodes and zero edges.
- networkx >= 3.0 is the only graph library used; no custom graph algorithms.

**Mermaid export format**:
```mermaid
flowchart TD
    subgraph Phase1["Phase 1: Security Remediation"]
        T1_1[Task 1.1: Fix IAM wildcards]
        T1_2[Task 1.2: Rotate keys]
    end
    subgraph Phase2["Phase 2: Network Integration"]
        T2_1[Task 2.1: Resolve CIDR overlap]
    end
    T1_1 --> T2_1
    T1_2 --> T2_1
```

---

### Component 5: `Report_Renderer` (`acquirekit/outputs/`)

**Purpose**: Serializes MergePlan to JSON and renders it to Markdown via Jinja2 template with embedded Mermaid diagram.

**Interface**:
```python
from pathlib import Path
from acquirekit.outputs.schemas.merge_plan_schema import MergePlan


class MergePlanRenderer:
    """Renders MergePlan to JSON and Markdown outputs."""

    def __init__(self, template_dir: Path = Path("acquirekit/outputs/templates")) -> None:
        ...

    def write_json(self, plan: MergePlan, path: Path) -> Path:
        """Write plan.model_dump_json(indent=2) to path. Returns path."""
        ...

    def write_markdown(
        self, plan: MergePlan, mermaid_diagram: str, path: Path
    ) -> Path:
        """Render merge_plan_template.md with Jinja2. Returns path.

        Template sections:
        - Executive Summary (phases, duration, tasks, quick wins)
        - Dependency Graph (embedded Mermaid)
        - Phase details (tasks with owner, effort, priority, dependencies)
        - Quick Wins section
        - Risk factors and success criteria per phase
        """
        ...
```


---

## Data Models

The schema lives in `acquirekit/outputs/schemas/merge_plan_schema.py`. It is the contract for Module 5 (Tracker) and CLI consumers.

### Owner enum

```python
from enum import Enum


class Owner(str, Enum):
    """Team assignment for a merge plan task."""
    ACQUIRED_TEAM = "acquired_team"
    PARENT_TEAM = "parent_team"
    BOTH = "both"
```

### Priority enum

```python
class Priority(str, Enum):
    """Task priority classification."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
```

### PlanTask model

```python
from pydantic import BaseModel, ConfigDict, Field


class PlanTask(BaseModel):
    """A single actionable work item within a Phase."""
    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(
        ..., min_length=1,
        description="Unique identifier within the plan, e.g. 'T1.1'.",
    )
    description: str = Field(
        ..., min_length=1,
        description="Human-readable task description.",
    )
    owner: Owner = Field(
        ...,
        description="Team responsible: acquired_team, parent_team, or both.",
    )
    effort_hours: float = Field(
        ..., gt=0,
        description="Estimated effort in hours. Must be > 0.",
    )
    priority: Priority = Field(
        ...,
        description="Priority classification: critical, high, medium, low.",
    )
    dependencies: list[str] = Field(
        default_factory=list,
        description="List of task_id strings this task depends on.",
    )
    is_quick_win: bool = Field(
        default=False,
        description="True if effort <= 8h and addresses HIGH/CRITICAL finding.",
    )
```

### Phase model

```python
from pydantic import Field, field_validator


class Phase(BaseModel):
    """A time-bounded unit of work within the MergePlan."""
    model_config = ConfigDict(extra="forbid")

    phase_number: int = Field(
        ..., ge=1,
        description="1-indexed execution sequence number.",
    )
    name: str = Field(
        ..., min_length=1,
        description="Human-readable phase name.",
    )
    objectives: list[str] = Field(
        ..., min_length=1,
        description="Phase objectives (at least one required).",
    )
    estimated_duration_weeks: float = Field(
        ..., ge=1.0, le=2.0,
        description="Phase duration in weeks, between 1.0 and 2.0 inclusive.",
    )
    tasks: list[PlanTask] = Field(
        ..., min_length=1,
        description="Tasks in this phase (at least one required).",
    )
    risk_factors: list[str] = Field(
        default_factory=list,
        description="Risks that could impact this phase.",
    )
    success_criteria: list[str] = Field(
        default_factory=list,
        description="Measurable criteria for phase completion.",
    )
```


### MergePlanMetadata model

```python
class MergePlanMetadata(BaseModel):
    """Provenance metadata for the generated plan."""
    model_config = ConfigDict(extra="forbid")

    source_inventory_account_id: str = Field(
        ..., pattern=r"^\d{12}$",
        description="Account ID from the source EnvironmentInventory.",
    )
    source_conflict_count: int = Field(
        ..., ge=0,
        description="Number of conflicts in the source ConflictReport.",
    )
    source_scorecard_available: bool = Field(
        ...,
        description="Whether a SecurityScorecard was provided.",
    )
    model_id: str = Field(
        ..., min_length=1,
        description="Bedrock model ID used for generation.",
    )
```

### MergePlan model (top-level)

```python
from datetime import datetime
from typing import Self
from pydantic import model_validator


class MergePlan(BaseModel):
    """Module 4 output — the typed integration roadmap.

    The model_validator enforces five structural invariants:
    1. Referential integrity — all dependency task_ids exist in the plan.
    2. Topological ordering — dependencies point to earlier/equal phases.
    3. Quick win consistency — quick_wins list matches is_quick_win tasks.
    4. Aggregate consistency — total_estimated_weeks == sum of phase durations.
    5. Task ID uniqueness — no duplicate task_ids across the plan.
    """
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(
        default="1.0",
        description="Schema contract version; pinned at '1.0'.",
    )
    acquired_account_id: str = Field(
        ..., pattern=r"^\d{12}$",
        description="12-digit AWS account ID of the acquired account.",
    )
    parent_account_id: str = Field(
        ..., pattern=r"^\d{12}$",
        description="12-digit AWS account ID of the parent account.",
    )
    generated_at: datetime = Field(
        ...,
        description="UTC timestamp of plan generation (ISO 8601).",
    )
    phases: list[Phase] = Field(
        ..., min_length=1,
        description="Phases ordered by execution sequence.",
    )
    quick_wins: list[str] = Field(
        default_factory=list,
        description="task_id list of tasks flagged as quick wins.",
    )
    total_estimated_weeks: float = Field(
        ..., gt=0,
        description="Sum of all phase durations.",
    )
    metadata: MergePlanMetadata = Field(
        ...,
        description="Provenance and source metadata.",
    )

    @model_validator(mode="after")
    def _check_plan_invariants(self) -> Self:
        """Enforce the five MergePlan structural invariants."""
        # Build task lookup: task_id → (PlanTask, phase_number)
        task_map: dict[str, tuple[PlanTask, int]] = {}
        all_task_ids: list[str] = []

        for phase in self.phases:
            for task in phase.tasks:
                all_task_ids.append(task.task_id)
                task_map[task.task_id] = (task, phase.phase_number)

        # Invariant 5: Task ID uniqueness
        if len(all_task_ids) != len(set(all_task_ids)):
            seen: set[str] = set()
            for tid in all_task_ids:
                if tid in seen:
                    raise ValueError(f"duplicate task_id: {tid!r}")
                seen.add(tid)

        # Invariant 1: Referential integrity
        for phase in self.phases:
            for task in phase.tasks:
                for dep_id in task.dependencies:
                    if dep_id not in task_map:
                        raise ValueError(
                            f"task {task.task_id!r} depends on "
                            f"{dep_id!r} which does not exist"
                        )

        # Invariant 2: Topological ordering
        for phase in self.phases:
            for task in phase.tasks:
                for dep_id in task.dependencies:
                    dep_phase = task_map[dep_id][1]
                    if dep_phase > phase.phase_number:
                        raise ValueError(
                            f"task {task.task_id!r} (phase {phase.phase_number}) "
                            f"depends on {dep_id!r} (phase {dep_phase}) — "
                            f"dependencies must be in earlier or equal phase"
                        )

        # Invariant 3: Quick win consistency
        for qw_id in self.quick_wins:
            if qw_id not in task_map:
                raise ValueError(
                    f"quick_wins contains {qw_id!r} which is not a valid task_id"
                )
            task_obj = task_map[qw_id][0]
            if not task_obj.is_quick_win:
                raise ValueError(
                    f"quick_wins contains {qw_id!r} but task.is_quick_win is False"
                )

        # Invariant 4: Aggregate consistency
        expected_total = sum(p.estimated_duration_weeks for p in self.phases)
        if abs(self.total_estimated_weeks - expected_total) > 0.001:
            raise ValueError(
                f"total_estimated_weeks ({self.total_estimated_weeks}) != "
                f"sum of phase durations ({expected_total})"
            )

        return self
```


---

## Retry Mechanism Design

The retry mechanism handles two categories of failure from Claude's response:

### Failure categories

| Category | Detection | Retry feedback |
|----------|-----------|----------------|
| **JSON parse failure** | `json.JSONDecodeError` | Inject the error message and position into the retry prompt |
| **Pydantic validation failure** | `pydantic.ValidationError` | Inject structured field-path + error-message pairs |
| **Bedrock throttling** | `ThrottlingException` | Exponential backoff (2^attempt seconds + jitter), then retry same prompt |
| **Bedrock service error** | `ModelErrorException`, `ServiceException` | Count as failed attempt, no prompt modification |
| **Bedrock timeout** | `ReadTimeoutError` | Count as failed attempt, no prompt modification |

### Retry algorithm

```python
ALGORITHM invoke_with_retry(base_prompt, max_retries=2)
INPUT:  base_prompt: str, max_retries: int
OUTPUT: MergePlan

BEGIN
  prompt ← base_prompt
  last_errors ← []

  FOR attempt IN range(1, max_retries + 2) DO  // 3 total
    TRY
      raw_response ← invoke_bedrock(prompt)
    EXCEPT ThrottlingException
      wait(2^attempt + random_jitter)
      CONTINUE  // does NOT count as a failed attempt
    EXCEPT (ModelErrorException, ServiceException, TimeoutError) AS e
      last_errors ← [str(e)]
      log_retry(attempt, type(e).__name__, "service error")
      IF attempt == max_retries + 1 THEN
        RAISE MergePlanGenerationError(last_errors, attempt, raw=None)
      CONTINUE
    END TRY

    result ← validate_response(raw_response)
    IF result IS MergePlan THEN
      RETURN result
    END IF

    // Validation failed — inject feedback
    last_errors ← result  // list[str] of error messages
    log_retry(attempt, "ValidationError", last_errors)
    prompt ← assemble_retry(base_prompt, last_errors, attempt)
  END FOR

  RAISE MergePlanGenerationError(last_errors, max_retries + 1, raw=raw_response)
END
```

### Error feedback escalation

- **Attempt 2**: `"Your previous response had these errors:\n{errors}\nPlease correct them and respond with valid JSON."`
- **Attempt 3**: `"CRITICAL: Your response MUST fix these exact issues:\n{errors}\nHere is the exact schema you must conform to:\n{full_schema}\nRespond ONLY with valid JSON."`

---

## Graph Visualization Approach

### Design decisions

1. **networkx for graph construction and export only** — it is NOT used for dependency validation or enforcement. The Pydantic `model_validator` handles all dependency checks.
2. **Two export formats**: Mermaid (for Markdown embedding) and DOT (for Graphviz rendering by external tools).
3. **Phase-based grouping**: Nodes are grouped into subgraphs/clusters by phase number for visual clarity.
4. **Color coding**: Each phase gets a distinct color. Quick-win nodes are highlighted with a bold border.

### Mermaid generation algorithm

```python
ALGORITHM export_mermaid(graph: nx.DiGraph) -> str
BEGIN
  lines ← ["flowchart TD"]

  // Group nodes by phase
  phases ← group_nodes_by_attribute(graph, "phase_number")

  FOR phase_num, nodes IN sorted(phases.items()) DO
    lines.append(f'    subgraph Phase{phase_num}[\"Phase {phase_num}\"]')
    FOR node IN nodes DO
      label ← truncate(graph.nodes[node]["description"], 40)
      IF graph.nodes[node].get("is_quick_win") THEN
        lines.append(f'        {node}[[\"{label}\"]]')  // stadium shape
      ELSE
        lines.append(f'        {node}[\"{label}\"]')
      END IF
    END FOR
    lines.append("    end")
  END FOR

  // Add edges
  FOR u, v IN graph.edges() DO
    lines.append(f"    {u} --> {v}")
  END FOR

  RETURN "\n".join(lines)
END
```

### DOT generation algorithm

```python
ALGORITHM export_dot(graph: nx.DiGraph) -> str
BEGIN
  lines ← ["digraph MergePlan {", "    rankdir=TB;"]

  // Phase clusters
  phases ← group_nodes_by_attribute(graph, "phase_number")
  FOR phase_num, nodes IN sorted(phases.items()) DO
    lines.append(f"    subgraph cluster_phase{phase_num} {{")
    lines.append(f'        label=\"Phase {phase_num}\";')
    lines.append(f"        color=\"{phase_color(phase_num)}\";")
    FOR node IN nodes DO
      attrs ← node_attrs(graph.nodes[node])
      lines.append(f"        {node} [{attrs}];")
    END FOR
    lines.append("    }")
  END FOR

  // Edges
  FOR u, v IN graph.edges() DO
    lines.append(f"    {u} -> {v};")
  END FOR

  lines.append("}")
  RETURN "\n".join(lines)
END
```

---

## CLI Design

### Entry point: `python -m acquirekit.agent.tools.merge_plan`

```python
import argparse
import sys
from pathlib import Path


def cli_main() -> None:
    """CLI entry point for Module 4 Merge Plan Generation."""
    parser = argparse.ArgumentParser(
        description="Generate a phased merge plan from AcquireKit assessment data.",
    )
    parser.add_argument(
        "--inventory", required=True, type=Path,
        help="Path to EnvironmentInventory JSON file.",
    )
    parser.add_argument(
        "--conflicts", required=True, type=Path,
        help="Path to ConflictReport JSON file.",
    )
    parser.add_argument(
        "--scorecard", required=False, type=Path, default=None,
        help="Path to SecurityScorecard JSON file (optional).",
    )
    parser.add_argument(
        "--output-dir", required=False, type=Path, default=None,
        help="Output directory. Defaults to ACQUIREKIT_OUTPUT_PATH env var.",
    )
    args = parser.parse_args()

    # Validate file existence
    for path, name in [(args.inventory, "inventory"), (args.conflicts, "conflicts")]:
        if not path.exists():
            print(f"Error: {name} file not found: {path}", file=sys.stderr)
            sys.exit(1)
    if args.scorecard and not args.scorecard.exists():
        print(f"Error: scorecard file not found: {args.scorecard}", file=sys.stderr)
        sys.exit(1)

    # Load and validate inputs
    inventory = EnvironmentInventory.model_validate_json(args.inventory.read_text())
    conflict_report = ConflictReport.model_validate_json(args.conflicts.read_text())
    scorecard = None
    if args.scorecard:
        scorecard = SecurityScorecard.model_validate_json(args.scorecard.read_text())

    # Resolve output dir
    output_dir = args.output_dir or Path(os.environ.get(
        "ACQUIREKIT_OUTPUT_PATH", "./outputs"
    ))

    # Generate
    generator = MergePlanGenerator(session=SessionManager(), ...)
    result = generator.generate(MergePlanRequest(
        inventory=inventory,
        conflict_report=conflict_report,
        scorecard=scorecard,
        output_dir=str(output_dir),
    ))

    # Print summary
    plan = result.merge_plan
    print(f"Merge plan generated successfully:")
    print(f"  Phases: {len(plan.phases)}")
    print(f"  Total tasks: {sum(len(p.tasks) for p in plan.phases)}")
    print(f"  Quick wins: {len(plan.quick_wins)}")
    print(f"  Estimated duration: {plan.total_estimated_weeks:.1f} weeks")
    print(f"  Output files:")
    print(f"    JSON: {result.json_path}")
    print(f"    Markdown: {result.markdown_path}")
    print(f"    Mermaid: {result.mermaid_path}")
    print(f"    DOT: {result.dot_path}")


if __name__ == "__main__":
    cli_main()
```


---

## Error Handling Strategy

### Error hierarchy

```python
class MergePlanError(Exception):
    """Base exception for Module 4."""


class MergePlanGenerationError(MergePlanError):
    """Raised when all retry attempts are exhausted.

    Attributes:
        last_errors: The validation errors from the final attempt.
        attempts_used: Total number of attempts made (always 3).
        raw_response: The raw response string from the final attempt (or None).
    """
    def __init__(
        self,
        last_errors: list[str],
        attempts_used: int,
        raw_response: str | None,
    ) -> None:
        self.last_errors = last_errors
        self.attempts_used = attempts_used
        self.raw_response = raw_response
        super().__init__(
            f"Merge plan generation failed after {attempts_used} attempts. "
            f"Last errors: {last_errors}"
        )


class InputValidationError(MergePlanError):
    """Raised when a required input fails Pydantic validation.

    Includes the field path and validation message so the caller
    can fix the input without inspecting the raw ValidationError.
    """
    def __init__(self, input_name: str, errors: list[str]) -> None:
        self.input_name = input_name
        self.errors = errors
        super().__init__(
            f"{input_name} validation failed: {errors}"
        )
```

### Error handling rules

| Scenario | Behavior |
|----------|----------|
| Invalid `EnvironmentInventory` | Raise `InputValidationError` immediately — no Bedrock call |
| Invalid `ConflictReport` | Raise `InputValidationError` immediately — no Bedrock call |
| Invalid `SecurityScorecard` | Log warning, proceed without scorecard (graceful degradation) |
| Claude returns invalid JSON | Retry with parse error feedback |
| Claude returns valid JSON, fails Pydantic | Retry with validation error feedback |
| All 3 attempts fail | Raise `MergePlanGenerationError` with details |
| `ThrottlingException` from Bedrock | Exponential backoff, does NOT consume an attempt |
| `ModelErrorException` / `ServiceException` | Counts as a failed attempt |
| Timeout from Bedrock | Counts as a failed attempt |
| Zero conflicts in input | Produce plan focused on operational improvements |
| Zero resources in input | Produce plan recommending re-discovery |
| Output directory not writable | Raise `OutputWriteError` after plan is generated |

---

## Fault Tolerance Design

### Zero-conflicts scenario

When `conflict_report.summary.total_conflicts == 0`:
- The prompt assembler includes: `"No conflicts detected. Focus the integration plan on operational best-practice adoption, cost optimization, and governance alignment."`
- Claude produces phases focused on operational improvements rather than conflict remediation.
- The output MergePlan has the same structure — no structural degradation.

### Zero-resources scenario

When `inventory.total_resources == 0`:
- The prompt assembler includes: `"The environment inventory contains zero resources. This likely indicates a discovery issue. Generate a single-phase plan recommending re-running the discovery module with expanded permissions."`
- The output is a valid MergePlan with a single phase.

### Bedrock throttling

- Handled outside the retry count: throttling triggers exponential backoff (`2^attempt` seconds + random jitter 0–1s) but does NOT consume a retry attempt.
- Maximum backoff cap: 30 seconds per wait.
- After 5 consecutive throttling events without a successful call, raise `MergePlanGenerationError` with a clear message about throttling.

---

## Key Functions with Formal Specifications

### Function 1: `MergePlanGenerator.generate`

```python
def generate(self, request: MergePlanRequest) -> MergePlanResult
```

**Preconditions**:
- `request.inventory` is a valid `EnvironmentInventory`.
- `request.conflict_report` is a valid `ConflictReport`.
- `request.scorecard` is either `None` or a valid `SecurityScorecard`.
- The execution environment has IAM permissions to call `bedrock:InvokeModel`.

**Postconditions**:
- `result.merge_plan` is a valid `MergePlan` passing all model_validator checks.
- Files exist at `result.json_path`, `result.markdown_path`, `result.mermaid_path`, `result.dot_path`.
- `result.attempts_used` is between 1 and 3 inclusive.
- No AWS API was called other than `bedrock:InvokeModel`.
- The full prompt/response was not persisted to disk or logged at INFO level.

**Failure modes (raise)**:
- `InputValidationError` if required inputs fail validation.
- `MergePlanGenerationError` if all 3 attempts fail.
- `OutputWriteError` if output files cannot be written.

---

### Function 2: `PromptAssembler.assemble`

```python
def assemble(
    self,
    inventory: EnvironmentInventory,
    conflict_report: ConflictReport,
    scorecard: "SecurityScorecard | None" = None,
) -> str
```

**Preconditions**:
- `inventory` and `conflict_report` are valid Pydantic models.
- The Jinja2 template exists at the configured path.

**Postconditions**:
- Returns a non-empty string.
- The string contains the inventory summary (resource count, types, regions, VPC count, IAM role count).
- The string contains the conflict summary (total, by type, by severity, descriptions).
- If `scorecard` is not None, the string contains the scorecard summary.
- The string contains the MergePlan JSON schema specification.
- The string contains the prioritization rules.
- The function is **deterministic**: same inputs → same output string.
- The string does NOT contain any AWS credentials or secret values.

**Failure modes**:
- `FileNotFoundError` if the template file is missing.
- `jinja2.TemplateError` if the template is malformed.

---

### Function 3: `GraphRenderer.build_graph`

```python
def build_graph(self, plan: MergePlan) -> nx.DiGraph
```

**Preconditions**:
- `plan` is a valid `MergePlan` (all invariants hold).

**Postconditions**:
- `graph.number_of_nodes() == sum(len(p.tasks) for p in plan.phases)`.
- `graph.number_of_edges() == sum(len(t.dependencies) for p in plan.phases for t in p.tasks)`.
- Every node has attributes: `task_id`, `owner`, `effort_hours`, `phase_number`, `is_quick_win`.
- Every edge `(u, v)` means task `v` depends on task `u`.
- If the plan has zero dependencies, the graph has zero edges.

**Failure modes**: None — a valid MergePlan always produces a valid graph.

---

### Function 4: `validate_response`

```python
def validate_response(raw_json: str) -> MergePlan | list[str]
```

**Preconditions**:
- `raw_json` is a string (possibly malformed JSON).

**Postconditions**:
- If the string is valid JSON and conforms to MergePlan schema: returns a `MergePlan` instance.
- If the string is not valid JSON: returns a list with one error describing the parse failure.
- If the string is valid JSON but fails Pydantic validation: returns a list of error strings with field paths.

**Failure modes**: None propagated — all failures are returned as error lists.

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Dependency referential integrity

*For any* valid `MergePlan`, every `task_id` string that appears in any task's `dependencies` list must exist as the `task_id` of a `PlanTask` defined somewhere in the plan's phases.

**Validates: Requirements 4.11, 6.1, 11.1**

### Property 2: Quick win consistency

*For any* valid `MergePlan`, every `task_id` in the `quick_wins` list must correspond to a `PlanTask` where `is_quick_win` is `True` and `effort_hours` is less than or equal to 8.

**Validates: Requirements 4.7, 4.12, 5.5, 11.2**

### Property 3: Aggregate duration consistency

*For any* valid `MergePlan`, `total_estimated_weeks` must equal the sum of `estimated_duration_weeks` across all phases (within floating-point tolerance of 0.001).

**Validates: Requirements 4.8, 11.3**

### Property 4: Topological dependency ordering

*For any* valid `MergePlan` and any `PlanTask` with a non-empty `dependencies` list, every referenced dependency task must reside in a phase with `phase_number` less than or equal to the dependent task's phase number.

**Validates: Requirements 6.2, 11.4**

### Property 5: Task ID uniqueness

*For any* valid `MergePlan`, the set of all `task_id` values across all phases must contain no duplicates — each `task_id` is globally unique within the plan.

**Validates: Requirements 4.6, 11.5**

### Property 6: Serialization round-trip

*For any* valid `MergePlan`, serializing the plan to JSON via `model_dump_json()` and then deserializing back via `MergePlan.model_validate_json()` must produce an equivalent object.

**Validates: Requirements 4.10, 8.1, 11.6**

### Property 7: Phase duration bounds

*For any* valid `MergePlan`, every `Phase` must have `estimated_duration_weeks` between 1.0 and 2.0 inclusive.

**Validates: Requirements 4.5, 11.7**
