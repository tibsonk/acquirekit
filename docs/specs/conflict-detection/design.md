# Design Document: Module 3 — Conflict Detection

## Overview

Module 3 (Conflict Detection) is the second Phase 1 deliverable for AcquireKit. It consumes two `EnvironmentInventory` instances — one from the **acquired** account (produced by Module 1 Discovery) and one representing the **parent** company's baseline — and identifies infrastructure conflicts that would break or compromise an integration of the two AWS environments. The output is a typed `ConflictReport` Pydantic v2 model serialized to both JSON (the machine contract consumed by Module 4 Merge Plan) and a Jinja2-rendered Markdown report (the human deliverable).

Module 3 is **strictly read-only and pure**: it operates entirely on in-memory `EnvironmentInventory` models and **never calls any AWS API** (Requirement 9.4). All of its inputs already live in memory, having been produced by Module 1. This makes the entire module deterministic and trivially testable — the same pair of inventories always produces the same `ConflictReport` (Requirement 10.6).

The module is **defensive by construction**, mirroring Module 1's fault-isolation contract: the `ConflictDetector` orchestrator runs five analyzers, and a failure in any single analyzer (or any single resource within an analyzer) is caught, logged, recorded as an `AnalysisWarning`, and never aborts the remaining analyzers (Requirement 9.1, 9.2, 9.3). A degenerate report (e.g., one analyzer crashed, four succeeded) is still valid output.

The five analyzers are:

| Analyzer | Conflict type produced | Core technique |
|----------|------------------------|----------------|
| `CIDRAnalyzer` | `CIDR_OVERLAP` | `ipaddress` stdlib, symmetric pairwise overlap |
| `NamingAnalyzer` | `NAMING_COLLISION` | set intersection on names (case rules per resource type) |
| `IAMAnalyzer` | `IAM_CONTRADICTION` | trust-policy + managed-policy inspection |
| `SecurityGroupAnalyzer` | `SECURITY_GROUP_OVERLAP` | ingress-rule inspection vs. CIDR/port allowlists |
| `QuotaAnalyzer` | `RESOURCE_QUOTA` | combined resource counts vs. default quotas |

---

## Architecture

```mermaid
graph TD
    subgraph Inputs["In-memory inputs (no AWS calls)"]
        ACQ[Acquired EnvironmentInventory]
        PARJSON[(Parent baseline JSON<br/>acquirekit/baselines/ or path)]
    end

    subgraph Module3["Module 3: acquirekit/agent/tools/conflicts.py"]
        BL[BaselineLoader]
        CD[ConflictDetector<br/>orchestrator]
        subgraph Analyzers["ConflictAnalyzer protocol implementations"]
            CIDR[CIDRAnalyzer]
            NAME[NamingAnalyzer]
            IAM[IAMAnalyzer]
            SG[SecurityGroupAnalyzer]
            QUOTA[QuotaAnalyzer]
        end
        RPT[ConflictReportRenderer<br/>JSON + Jinja2 Markdown]
    end

    subgraph Schema["acquirekit/outputs/schemas/conflict_schema.py"]
        CR[ConflictReport]
    end

    subgraph Outputs
        JSON[(conflicts.json)]
        MD[(conflicts.md)]
    end

    ACQ --> CD
    PARJSON --> BL --> CD
    CD --> CIDR
    CD --> NAME
    CD --> IAM
    CD --> SG
    CD --> QUOTA
    CIDR --> CD
    NAME --> CD
    IAM --> CD
    SG --> CD
    QUOTA --> CD
    CD --> CR
    CR --> RPT
    RPT --> JSON
    RPT --> MD
    JSON --> M4[Module 4: Merge Plan]
```

### Component responsibilities at a glance

| Component | Role |
|-----------|------|
| `BaselineLoader` | Loads + validates a parent `EnvironmentInventory` from a JSON file path or `acquirekit/baselines/`. Surfaces descriptive errors for missing/unreadable/malformed files (Req 1.6, 1.7). |
| `ConflictDetector` | Validates both inventories, runs the five analyzers with per-analyzer fault isolation, aggregates `ConflictEntry` and `AnalysisWarning` lists, builds the `ConflictSummary`, assembles the final `ConflictReport`. |
| `ConflictAnalyzer` (protocol) | Common interface every analyzer implements: `analyze(acquired, parent) -> tuple[list[ConflictEntry], list[AnalysisWarning]]`. |
| `CIDRAnalyzer` | Pairwise IPv4 overlap detection across VPC + subnet CIDRs using `ipaddress`. Symmetric (Req 2.10). |
| `NamingAnalyzer` | IAM role / S3 bucket / Lambda name collisions with per-type case rules. |
| `IAMAnalyzer` | External-account trust, wildcard principals, overly permissive policies. |
| `SecurityGroupAnalyzer` | Extracts SGs from `resources`, flags open ports / `0.0.0.0/0` ingress. |
| `QuotaAnalyzer` | Combined VPC / EIP / IAM-role counts vs. default AWS quotas. |
| `ConflictReportRenderer` | `model_dump_json(indent=2)` + Jinja2 Markdown rendering. |
| `ConflictReport` (Pydantic model) | The typed output contract consumed by Module 4. |

### Defensive fault-isolation pattern

Every analyzer is invoked inside a `try/except` boundary owned by `ConflictDetector`. Two layers of isolation exist, exactly mirroring Module 1:

1. **Per-analyzer** — if `analyzer.analyze(...)` raises, the detector catches it, appends an `AnalysisWarning(analyzer=<name>, message=<exc>, skipped_resource=None)`, and proceeds to the next analyzer (Req 9.1).
2. **Per-resource** — inside each analyzer, every per-resource computation (parsing a CIDR string, parsing a trust policy JSON) is wrapped so a single malformed resource is skipped with a warning rather than aborting the analyzer (Req 2.9, 4.7, 9.2).

---

## Sequence Diagrams

### Top-level detection flow

```mermaid
sequenceDiagram
    participant Caller as Caller (Agent or CLI)
    participant CD as ConflictDetector
    participant BL as BaselineLoader
    participant AZ as Analyzer (xN)
    participant CR as ConflictReport
    participant RND as ConflictReportRenderer

    Caller->>CD: detect(acquired, parent_or_path, output_dir)
    alt parent given as path
        CD->>BL: load(path)
        BL->>BL: read file + EnvironmentInventory.model_validate_json
        BL-->>CD: parent inventory  (or raise descriptive error)
    end
    CD->>CD: validate acquired + parent (Pydantic)

    loop for each analyzer [CIDR, Naming, IAM, SG, Quota]
        CD->>AZ: analyze(acquired, parent)
        alt analyzer succeeds
            AZ-->>CD: (conflicts, warnings)
        else analyzer raises
            CD->>CD: catch, log, append AnalysisWarning
        end
        CD->>CD: extend conflicts[], warnings[]
    end

    CD->>CD: assign deterministic conflict_ids + sort
    CD->>CD: build ConflictSummary (counts by type/severity)
    CD->>CR: ConflictReport(...)  (model_validators enforce consistency)
    CD->>RND: write_json(report) + write_markdown(report)
    RND-->>Caller: paths to conflicts.json + conflicts.md
```

### Per-resource defensive handling inside an analyzer (CIDR shown)

```mermaid
sequenceDiagram
    participant AZ as CIDRAnalyzer
    participant IP as ipaddress
    participant Log as Logger

    loop for each (acquired_cidr, parent_cidr) pair
        AZ->>IP: ip_network(acquired_cidr, strict=False)
        alt both parse OK
            IP-->>AZ: networks
            AZ->>IP: net_a.overlaps(net_b)
            alt overlap
                AZ->>AZ: build ConflictEntry (severity by VPC vs subnet)
            end
        else malformed CIDR string
            IP-->>AZ: ValueError
            AZ->>Log: warning(skipped malformed CIDR)
            AZ->>AZ: append AnalysisWarning, continue
        end
    end
    AZ-->>AZ: return (conflicts, warnings)
```

---

## Components and Interfaces

### Component 1: `ConflictAnalyzer` protocol (`acquirekit/agent/tools/conflicts.py`)

The common contract every analyzer implements. Keeping it a `typing.Protocol` lets `ConflictDetector` iterate over a heterogeneous list of analyzers uniformly and makes each analyzer independently unit-testable.

```python
from typing import Protocol
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.conflict_schema import ConflictEntry, AnalysisWarning

class ConflictAnalyzer(Protocol):
    """Common interface for all five conflict analyzers."""

    name: str  # e.g., "CIDRAnalyzer" — used in AnalysisWarning + logs

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Return all conflicts this analyzer detects plus any per-resource
        warnings. MUST NOT raise for per-resource data problems — those become
        AnalysisWarning entries. MUST NOT call any AWS API.
        """
```

**Contract for every analyzer:**
- Pure function of its two inputs — no I/O, no AWS calls, no mutation of inputs.
- Per-resource failures (malformed CIDR, unparseable trust policy) are caught internally and returned as `AnalysisWarning`, never raised.
- `conflict_id` values are **not** assigned by the analyzer; the analyzer leaves `conflict_id` as a deterministic content-derived value (see `ConflictDetector.detect`) so that ID assignment stays centralized and symmetric.

### Component 2: `ConflictDetector` (orchestrator, `acquirekit/agent/tools/conflicts.py`)

```python
from pathlib import Path
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.conflict_schema import ConflictReport

class ConflictDetector:
    """Top-level orchestrator. Runs all analyzers with fault isolation and
    assembles the ConflictReport. Never calls AWS."""

    def __init__(
        self,
        analyzers: list[ConflictAnalyzer] | None = None,
        logger=None,
    ) -> None:
        """`analyzers=None` installs the default five in canonical order:
        [CIDRAnalyzer, NamingAnalyzer, IAMAnalyzer,
         SecurityGroupAnalyzer, QuotaAnalyzer]."""

    def detect(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> ConflictReport:
        """Run every analyzer, aggregate results, build the ConflictReport.
        A single analyzer raising never aborts the others (Req 9.1)."""

    def detect_from_paths(
        self,
        acquired: EnvironmentInventory,
        parent_path: str | Path,
    ) -> ConflictReport:
        """Convenience wrapper: load + validate the parent baseline from a JSON
        path via BaselineLoader, then call detect(...)."""
```

**Responsibilities:**
- Validate that both inputs conform to `EnvironmentInventory` (Req 1.1–1.3). When passed already-constructed models, re-validation is a cheap `model_validate(model.model_dump())` guard; when passed a path, validation happens in `BaselineLoader`.
- Iterate the analyzers in a fixed canonical order so output ordering is deterministic (Req 10.6).
- Wrap each analyzer call in `try/except Exception` (Req 9.1).
- Assign each `ConflictEntry` a deterministic `conflict_id` and sort the final list (canonical order: conflict_type, then severity rank, then `conflict_id`).
- Build the `ConflictSummary` from the final conflict list (Req 7.5).
- Construct the `ConflictReport`, whose model_validators enforce aggregate consistency (Req 7.6–7.8) and duplicate-id detection (Req 7.11).

### Component 3: `CIDRAnalyzer`

- Compares **every** acquired VPC CIDR (primary + `additional_cidr_blocks`) against **every** parent VPC CIDR (Req 2.1), and **every** acquired subnet CIDR against **every** parent subnet CIDR (Req 2.2), using `ipaddress.ip_network(..., strict=False).overlaps(...)`.
- VPC-level overlap → `CRITICAL` (Req 2.4). Subnet-level overlap with no enclosing VPC-level overlap → `HIGH` (Req 2.5).
- Records the overlapping address range in `metadata` (Req 2.3) and a type-appropriate `recommended_resolution` (Req 2.6, 2.7).
- Malformed CIDR strings are skipped with an `AnalysisWarning` (Req 2.9).
- **Symmetric** (Req 2.10): see the overlap helper and Property 2.

### Component 4: `NamingAnalyzer`

- IAM roles: case-**sensitive** comparison of `role_name` across both `iam_roles` lists → `NAMING_COLLISION`, `HIGH` (Req 3.1, 3.4, 3.9).
- S3 buckets: case-**insensitive** comparison of bucket resource IDs (filtered from `resources` by `resource_type == "AWS::S3::Bucket"`) → `CRITICAL` (Req 3.2, 3.5, 3.9).
- Lambda functions: case-**sensitive** comparison of function resource IDs (filtered by `resource_type == "AWS::Lambda::Function"`), collisions **in the same region** → `MEDIUM` (Req 3.3, 3.6, 3.9).
- Each entry carries both ARNs (or resource IDs when ARN absent) (Req 3.7) and a prefix-convention resolution (e.g., `acquired-<name>`) (Req 3.8).

### Component 5: `IAMAnalyzer`

- For every acquired role's `trust_policy`, extracts the `Principal` of each statement and flags:
  - `"Principal": "*"` (any principal) → `IAM_CONTRADICTION`, `CRITICAL` (Req 4.5).
  - AWS-principal account IDs outside both the acquired and parent account IDs → external trust, `HIGH` (Req 4.1, 4.2).
- Overly permissive policies: `attached_managed_policies` containing `AdministratorAccess` / `PowerUserAccess`, or any inline/statement with `"Effect":"Allow","Action":"*","Resource":"*"` → `HIGH` (Req 4.3, 4.4).
- Each entry includes role name, role ARN, and the offending policy clause in `metadata`/`description` (Req 4.6).
- Trust policies that fail JSON parsing are skipped with an `AnalysisWarning` (Req 4.7).

### Component 6: `SecurityGroupAnalyzer`

- Extracts SGs from `resources` where `resource_type == "AWS::EC2::SecurityGroup"` (Req 5.6). Ingress rules are read from `properties` (the raw EC2 `IpPermissions` shape).
- `0.0.0.0/0` ingress on a **sensitive** port (22, 3389, 3306, 5432, 1433, 27017, 6379) → `SECURITY_GROUP_OVERLAP`, `CRITICAL` (Req 5.3).
- `0.0.0.0/0` ingress on any other port → `HIGH` (Req 5.2).
- Acquired ingress whose source CIDR overlaps a parent VPC CIDR with no matching parent allowance → flagged (Req 5.1).
- Each entry includes SG IDs, rule detail (protocol, port range, source CIDR), and affected VPC IDs (Req 5.4) plus a restrict-source resolution (Req 5.5).

### Component 7: `QuotaAnalyzer`

- VPCs per region: combined count (acquired + parent) > 5 → `RESOURCE_QUOTA`, `MEDIUM` (Req 6.1, 6.4).
- Elastic IPs per region (resources of type `AWS::EC2::EIP`): combined > 5 → `MEDIUM` (Req 6.2).
- IAM roles per account: combined `len(iam_roles)` > 1000 → `MEDIUM` (Req 6.3).
- Each entry records resource type, combined count, and the default limit in `metadata` (Req 6.5) plus a Service-Quotas-increase resolution (Req 6.6).

### Component 8: `BaselineLoader`

```python
class BaselineLoader:
    def load(self, path: str | Path) -> EnvironmentInventory:
        """Read a parent baseline JSON file and validate it as an
        EnvironmentInventory. Raises BaselineLoadError (descriptive, includes
        the path and OS-level message) if the file is missing/unreadable
        (Req 1.7), or pydantic.ValidationError with field path if malformed
        (Req 1.3)."""
```

### Component 9: `ConflictReportRenderer` (`acquirekit/outputs/`)

```python
from pathlib import Path
from acquirekit.outputs.schemas.conflict_schema import ConflictReport

class ConflictReportRenderer:
    def __init__(self, template_dir: Path) -> None: ...

    def write_json(self, report: ConflictReport, path: Path) -> Path:
        """Write report.model_dump_json(indent=2). Round-trippable (Req 8.1, 12.1)."""

    def write_markdown(self, report: ConflictReport, path: Path) -> Path:
        """Render acquirekit/outputs/templates/conflict_template.md via Jinja2.
        Groups by conflict_type, sorts CRITICAL→INFO within group (Req 8.3),
        includes an executive summary (Req 8.4) and per-conflict resolution
        (Req 8.5). Emits a 'no conflicts detected' report when empty (Req 8.6)."""
```

The Jinja2 template (`acquirekit/outputs/templates/conflict_template.md`) renders: a title with both account IDs + analysis timestamp; an executive summary table (counts by type and severity); per-type sections with conflicts sorted by severity; each conflict's title, description, affected resource IDs, and recommended resolution; an `analysis_warnings` section when any analyzer degraded; and a clean "no conflicts — environments appear compatible for integration" body when `conflicts` is empty.

---

## Data Models

All models live in `acquirekit/outputs/schemas/conflict_schema.py`. The shared `Severity` enum is **imported and reused** from `inventory_schema` rather than redefined, keeping the severity contract identical across modules.

```python
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

# Reuse the shared severity enum — do NOT redefine it.
from acquirekit.outputs.schemas.inventory_schema import Severity


class ConflictType(str, Enum):
    """Categories of integration conflict. Inherits from str so JSON
    serialization is the bare string (e.g., "CIDR_OVERLAP")."""
    CIDR_OVERLAP = "CIDR_OVERLAP"
    NAMING_COLLISION = "NAMING_COLLISION"
    IAM_CONTRADICTION = "IAM_CONTRADICTION"
    SECURITY_GROUP_OVERLAP = "SECURITY_GROUP_OVERLAP"
    RESOURCE_QUOTA = "RESOURCE_QUOTA"


class ConflictEntry(BaseModel):
    """A single conflict finding (Req 7.10)."""
    model_config = ConfigDict(extra="forbid")

    conflict_id: str = Field(..., min_length=1,
        description="Unique, deterministic ID derived from conflict content.")
    conflict_type: ConflictType
    severity: Severity
    title: str = Field(..., min_length=1, description="Human-readable summary.")
    description: str = Field(..., min_length=1, description="Detailed explanation.")
    acquired_resource_id: str = Field(
        ..., description="Acquired-side resource ID/ARN; '' if not applicable.")
    parent_resource_id: str = Field(
        ..., description="Parent-side resource ID/ARN; '' if not applicable.")
    recommended_resolution: str = Field(..., min_length=1,
        description="Actionable remediation guidance.")
    metadata: dict[str, Any] = Field(default_factory=dict,
        description="Type-specific data (CIDR ranges, policy clauses, ports).")


class ConflictSummary(BaseModel):
    """Aggregate counts (Req 7.5)."""
    model_config = ConfigDict(extra="forbid")

    total_conflicts: int = Field(..., ge=0)
    conflicts_by_type: dict[ConflictType, int] = Field(default_factory=dict)
    conflicts_by_severity: dict[Severity, int] = Field(default_factory=dict)


class AnalysisWarning(BaseModel):
    """One analyzer degradation or skipped resource (Req 9.3)."""
    model_config = ConfigDict(extra="forbid")

    analyzer: str = Field(..., min_length=1,
        description="Analyzer name, e.g., 'CIDRAnalyzer'.")
    message: str = Field(..., min_length=1,
        description="What went wrong / what was skipped.")
    skipped_resource: str | None = Field(default=None,
        description="Resource ID skipped, when scoped to one resource.")


class ConflictReport(BaseModel):
    """Module 3 output — the contract consumed by Module 4 (Req 7)."""
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0")               # Req 7.1
    acquired_account_id: str = Field(..., pattern=r"^\d{12}$")  # Req 7.2
    parent_account_id: str = Field(..., pattern=r"^\d{12}$")    # Req 7.2
    analysis_timestamp: datetime                              # Req 7.3 (UTC)
    conflicts: list[ConflictEntry] = Field(default_factory=list)  # Req 7.4
    summary: ConflictSummary                                  # Req 7.5
    analysis_warnings: list[AnalysisWarning] = Field(default_factory=list)  # Req 9.3

    @model_validator(mode="after")
    def _check_aggregate_consistency(self) -> Self:
        # Req 7.6 — summary.total_conflicts == len(conflicts)
        if self.summary.total_conflicts != len(self.conflicts):
            raise ValueError(
                "summary.total_conflicts must equal len(conflicts): "
                f"{self.summary.total_conflicts} != {len(self.conflicts)}")

        # Req 7.7 — conflicts_by_type values sum to total, and match actuals
        expected_by_type: dict[ConflictType, int] = {}
        for c in self.conflicts:
            expected_by_type[c.conflict_type] = \
                expected_by_type.get(c.conflict_type, 0) + 1
        if self.summary.conflicts_by_type != expected_by_type:
            raise ValueError(
                "summary.conflicts_by_type must match per-type counts: "
                f"got {self.summary.conflicts_by_type!r}, "
                f"expected {expected_by_type!r}")

        # Req 7.8 — conflicts_by_severity values sum to total, and match actuals
        expected_by_sev: dict[Severity, int] = {}
        for c in self.conflicts:
            expected_by_sev[c.severity] = expected_by_sev.get(c.severity, 0) + 1
        if self.summary.conflicts_by_severity != expected_by_sev:
            raise ValueError(
                "summary.conflicts_by_severity must match per-severity counts: "
                f"got {self.summary.conflicts_by_severity!r}, "
                f"expected {expected_by_sev!r}")

        # Req 7.11 — no duplicate conflict_id values
        seen: set[str] = set()
        for c in self.conflicts:
            if c.conflict_id in seen:
                raise ValueError(f"duplicate conflict_id: {c.conflict_id!r}")
            seen.add(c.conflict_id)

        return self
```

**Design notes:**
- `acquired_resource_id` / `parent_resource_id` are non-optional strings (empty `""` when a side does not apply, e.g., an acquired-only `0.0.0.0/0` SG rule has no parent counterpart) so Module 4 never has to null-check.
- `conflicts_by_type` / `conflicts_by_severity` use the enums as keys; Pydantic serializes them to their string values in JSON, satisfying Req 12.3.
- `datetime` fields serialize to ISO 8601 (Req 12.4) by default in Pydantic v2.
- Combining all four checks into one `model_validator(mode="after")` surfaces every violation through a single `ValidationError`, keeping test output readable (same pattern as Module 1).

### Deterministic `conflict_id`

To make reports reproducible (Req 10.6) and symmetric (Req 2.10), `conflict_id` is a content hash, **not** a UUID or counter:

```
conflict_id = f"{conflict_type.value}-{sha1(canonical_key)[:12]}"
```

where `canonical_key` is built from the conflict's defining attributes with both resource sides **sorted** (e.g., for CIDR overlap: `"|".join(sorted([acquired_cidr, parent_cidr]))`). Sorting the sides means swapping acquired/parent yields the identical key, hence the identical ID — which is what makes the conflict *set* symmetric.

---

## Key Functions with Formal Specifications

### Function 1: `ConflictDetector.detect`

```python
def detect(self, acquired: EnvironmentInventory,
           parent: EnvironmentInventory) -> ConflictReport
```

**Preconditions:**
- `acquired` and `parent` are valid `EnvironmentInventory` instances (or re-validated as such; Req 1.1).
- `self.analyzers` is a non-empty list of `ConflictAnalyzer`.

**Postconditions:**
- Returns a `ConflictReport` whose `acquired_account_id == acquired.account_id` and `parent_account_id == parent.account_id`.
- `report.summary.total_conflicts == len(report.conflicts)` and both `conflicts_by_*` maps match the actual conflict list (enforced by the model_validator; Req 7.6–7.8).
- For every analyzer that raised, exactly one `AnalysisWarning` with that analyzer's `name` appears in `report.analysis_warnings` (Req 9.1, 9.3).
- No AWS API was called (Req 9.4).
- All `conflict_id` values are unique (Req 7.11).
- Output is deterministic: calling `detect` twice on equal inputs yields equal reports modulo `analysis_timestamp` (Req 10.6).

**Failure modes (raise):**
- `pydantic.ValidationError` if `acquired` or `parent` fails schema validation (Req 1.2, 1.3).
- Does **not** raise for analyzer failures — those are isolated (Req 9.1).

**Loop invariant (analyzer loop):** after processing analyzer *i*, `conflicts` holds every conflict from analyzers `0..i` that succeeded, and `analysis_warnings` holds one entry for each of analyzers `0..i` that raised, plus all per-resource warnings they returned.

### Function 2: `CIDRAnalyzer.analyze`

```python
def analyze(self, acquired, parent) -> tuple[list[ConflictEntry], list[AnalysisWarning]]
```

**Preconditions:** `acquired` and `parent` are valid inventories (their `vpcs` lists may be empty — Req 1.4, 1.5).

**Postconditions:**
- Returns one `CIDR_OVERLAP` `ConflictEntry` for each overlapping (acquired CIDR, parent CIDR) pair across VPC primary+additional CIDRs (Req 2.1) and subnet CIDRs (Req 2.2).
- VPC-level overlaps have `severity == CRITICAL`; subnet-level-only overlaps have `severity == HIGH` (Req 2.4, 2.5).
- Each entry's `metadata` contains both CIDRs and the overlapping range (Req 2.3).
- Malformed CIDR strings produce an `AnalysisWarning` and are excluded; all other pairs still processed (Req 2.9).
- **Symmetry invariant:** `set_of_ids(analyze(a, b)) == set_of_ids(analyze(b, a))` — the set of `conflict_id`s is independent of argument order (Req 2.10). Holds because `conflict_id` derives from the sorted CIDR pair.
- Empty `vpcs` on either side yields zero CIDR conflicts, not an error (Req 1.4, 1.5).

### Function 3: `NamingAnalyzer.analyze`

```python
def analyze(self, acquired, parent) -> tuple[list[ConflictEntry], list[AnalysisWarning]]
```

**Preconditions:** valid inventories.

**Postconditions:**
- Produces a `NAMING_COLLISION` entry for each name present in both inventories, per resource class:
  - IAM role names compared **case-sensitively**, severity `HIGH` (Req 3.1, 3.4, 3.9).
  - S3 bucket names compared **case-insensitively**, severity `CRITICAL` (Req 3.2, 3.5, 3.9).
  - Lambda function names compared **case-sensitively** and only when in the **same region**, severity `MEDIUM` (Req 3.3, 3.6, 3.9).
- Each entry carries both sides' ARNs (or resource IDs) (Req 3.7) and a prefix-strategy resolution (Req 3.8).
- **Invariant:** a name appearing in only one inventory never produces a collision.

### Function 4: `IAMAnalyzer.analyze`

```python
def analyze(self, acquired, parent) -> tuple[list[ConflictEntry], list[AnalysisWarning]]
```

**Preconditions:** valid inventories; `acquired.account_id` and `parent.account_id` are 12-digit strings.

**Postconditions:**
- For each acquired role: a `CRITICAL` entry if its trust policy allows `"Principal": "*"` (Req 4.5); a `HIGH` entry if it trusts an AWS account outside `{acquired.account_id, parent.account_id}` (Req 4.1, 4.2); a `HIGH` entry if it has `AdministratorAccess`/`PowerUserAccess` or an `Allow `*`:`*`` statement (Req 4.3, 4.4).
- Each entry includes role name, role ARN, and the offending clause (Req 4.6).
- A role whose `trust_policy` cannot be parsed as JSON yields an `AnalysisWarning` and is skipped; remaining roles still analyzed (Req 4.7).
- **Invariant:** only acquired-side roles generate entries; the parent baseline supplies the trusted-account allowlist, never findings of its own.

### Function 5: `_cidrs_overlap` (helper)

```python
def _cidrs_overlap(cidr_a: str, cidr_b: str) -> str | None
```

**Preconditions:** `cidr_a`, `cidr_b` are strings (possibly malformed).

**Postconditions:**
- Returns a string describing the overlapping range if the two IPv4 networks overlap, else `None`.
- **Symmetric:** `_cidrs_overlap(x, y)` is truthy iff `_cidrs_overlap(y, x)` is truthy (both delegate to `ipaddress` `.overlaps`, which is commutative).
- Raises `ValueError` (caught by the caller) if either string is not a valid IPv4 network — the caller converts this into an `AnalysisWarning` (Req 2.9).

---

## Algorithmic Pseudocode

### CIDR overlap detection (the highest-value, most complex analyzer)

```python
ALGORITHM cidr_analyze(acquired, parent)
INPUT:  acquired, parent : EnvironmentInventory
OUTPUT: (conflicts, warnings)

BEGIN
  conflicts ← []
  warnings  ← []

  # 1. Build flat, labeled CIDR lists for each side.
  #    Each item: (cidr_string, level, owner_id, region)
  #    level ∈ {"vpc", "subnet"}
  acq_cidrs ← collect_cidrs(acquired)     # primary + additional + subnets
  par_cidrs ← collect_cidrs(parent)

  # 2. Pre-parse, isolating malformed strings as warnings (Req 2.9).
  acq_parsed ← []
  FOR each item IN acq_cidrs DO
    TRY
      net ← ip_network(item.cidr, strict=False)
      acq_parsed.append((net, item))
    EXCEPT ValueError AS e
      warnings.append(AnalysisWarning(
        analyzer="CIDRAnalyzer",
        message="malformed acquired CIDR " + item.cidr + ": " + str(e),
        skipped_resource=item.owner_id))
    END TRY
  END FOR
  par_parsed ← (same as above for parent)

  # 3. Pairwise overlap check. ipaddress.overlaps is commutative ⇒ symmetric.
  FOR each (net_a, item_a) IN acq_parsed DO
    FOR each (net_b, item_b) IN par_parsed DO
      IF net_a.overlaps(net_b) THEN
        is_vpc_level ← (item_a.level == "vpc" AND item_b.level == "vpc")
        severity ← CRITICAL IF is_vpc_level ELSE HIGH        # Req 2.4 / 2.5
        overlap_range ← describe_overlap(net_a, net_b)        # Req 2.3

        # canonical, order-independent key ⇒ symmetric conflict_id (Req 2.10)
        key ← join("|", sorted([item_a.cidr, item_b.cidr]))
        cid ← "CIDR_OVERLAP-" + sha1(key)[:12]

        resolution ← (
          "Acquired VPC requires full CIDR re-addressing before peering"   # Req 2.6
          IF is_vpc_level ELSE
          "Subnet-level re-addressing or VPC segmentation required"        # Req 2.7
        )

        conflicts.append(ConflictEntry(
          conflict_id=cid,
          conflict_type=CIDR_OVERLAP,
          severity=severity,
          title="CIDR overlap: " + item_a.cidr + " ↔ " + item_b.cidr,
          description=...,
          acquired_resource_id=item_a.owner_id,
          parent_resource_id=item_b.owner_id,
          recommended_resolution=resolution,
          metadata={
            "acquired_cidr": item_a.cidr, "parent_cidr": item_b.cidr,
            "overlap_range": overlap_range, "level": item_a.level + "/" + item_b.level,
          }))
      END IF
    END FOR
  END FOR

  # 4. Deduplicate by conflict_id (identical CIDRs across multiple resources
  #    collapse to one entry; satisfies Req 7.11 before report assembly).
  conflicts ← dedupe_by_conflict_id(conflicts)

  RETURN (conflicts, warnings)
END
```

**Loop invariant (pairwise loop):** after processing acquired item *i*, `conflicts` contains a `CIDR_OVERLAP` entry for every overlapping pair `(acq_parsed[0..i], par_parsed[*])`, each tagged with the correct VPC/subnet severity, and no entry exists for a non-overlapping pair.

**Complexity:** `O(|acq_cidrs| × |par_cidrs|)`. For the Req 11.1 worst case (500 VPCs × 50 subnets ≈ 25 500 CIDRs per side), the parse step is `O(n)` and the pairwise step is `O(n²)`; the `.overlaps` call is a constant-time integer comparison, keeping the run well within the 30-second budget. A future optimization (interval tree / sorted-prefix pruning) is noted but out of scope for Phase 1.

### Main `detect()` orchestration loop

```python
ALGORITHM detect(acquired, parent)
INPUT:  acquired, parent : EnvironmentInventory
OUTPUT: report : ConflictReport

BEGIN
  # 1. Validate inputs (Req 1.1–1.3) — re-validate already-typed models cheaply.
  acquired ← EnvironmentInventory.model_validate(acquired.model_dump())
  parent   ← EnvironmentInventory.model_validate(parent.model_dump())

  all_conflicts ← []
  all_warnings  ← []

  # 2. Run each analyzer with per-analyzer fault isolation (Req 9.1).
  FOR each analyzer IN self.analyzers DO     # fixed canonical order ⇒ Req 10.6
    TRY
      (conflicts, warnings) ← analyzer.analyze(acquired, parent)
      all_conflicts.extend(conflicts)
      all_warnings.extend(warnings)
    EXCEPT Exception AS e
      log.error("analyzer %s failed: %s", analyzer.name, e)
      all_warnings.append(AnalysisWarning(
        analyzer=analyzer.name,
        message="analyzer raised: " + str(e),
        skipped_resource=None))
      # continue to next analyzer — never abort (Req 9.1)
    END TRY
  END FOR

  # 3. Global dedupe by conflict_id across analyzers (Req 7.11).
  all_conflicts ← dedupe_by_conflict_id(all_conflicts)

  # 4. Deterministic ordering: (conflict_type, severity_rank, conflict_id).
  all_conflicts ← sort(all_conflicts,
    key=(c.conflict_type.value, severity_rank(c.severity), c.conflict_id))

  # 5. Build summary from the final list (Req 7.5).
  summary ← ConflictSummary(
    total_conflicts=len(all_conflicts),
    conflicts_by_type=count_by(all_conflicts, key=conflict_type),
    conflicts_by_severity=count_by(all_conflicts, key=severity))

  # 6. Assemble report; model_validators enforce Req 7.6–7.8 + 7.11.
  report ← ConflictReport(
    acquired_account_id=acquired.account_id,
    parent_account_id=parent.account_id,
    analysis_timestamp=now_utc(),
    conflicts=all_conflicts,
    summary=summary,
    analysis_warnings=all_warnings)

  RETURN report
END
```

**Loop invariant (analyzer loop):** after iteration *i*, `all_conflicts` = the union of conflicts from successful analyzers in `0..i`, and `all_warnings` contains one analyzer-level warning for each raised analyzer in `0..i` plus every per-resource warning returned by successful ones.


---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

Module 3 is an exceptionally good fit for property-based testing: it is a pure, deterministic, in-memory transformation (`EnvironmentInventory × EnvironmentInventory → ConflictReport`) with rich universal invariants (round-trips, symmetry, aggregate consistency, deterministic severity). The properties below were derived from the prework analysis; per-criterion severity and structural rules were folded into each analyzer's detection property, and redundant counting/serialization criteria were consolidated.

The rendering criteria (Req 8.1–8.6) are **not** property-based — Markdown layout is verified with snapshot/example tests (see Testing Strategy). The performance criteria (Req 11.1–11.3) are verified with a timed smoke test, not PBT.

### Property 1: ConflictReport serialization round-trip

*For any* valid `ConflictReport`, deserializing its JSON serialization reproduces an equivalent report: `ConflictReport.model_validate_json(report.model_dump_json(indent=2)) == report`.

**Validates: Requirements 7.9, 12.1, 12.2**

### Property 2: CIDR overlap detection is correct, severity-ranked, and complete

*For any* pair of inventories, the `CIDRAnalyzer` produces a `CIDR_OVERLAP` `ConflictEntry` for an (acquired CIDR, parent CIDR) pair **if and only if** the two networks overlap under `ipaddress`; every such entry has `severity == CRITICAL` when both sides are VPC-level CIDRs and `severity == HIGH` for a subnet-level-only overlap, and its `metadata` carries both CIDR strings and the overlapping range with both resource IDs populated.

**Validates: Requirements 2.1, 2.2, 2.3, 2.4, 2.5, 10.1, 10.2**

### Property 3: CIDR detection is symmetric

*For any* pair of inventories `(a, b)`, the set of `conflict_id`s produced by analyzing `(a, b)` equals the set produced by analyzing `(b, a)`: swapping which inventory is "acquired" versus "parent" never changes the set of detected CIDR overlaps.

**Validates: Requirements 2.10**

### Property 4: ConflictReport aggregate consistency and unique IDs

*For any* `ConflictReport` produced by `ConflictDetector.detect`, `summary.total_conflicts == len(conflicts)`, the values of `summary.conflicts_by_type` and `summary.conflicts_by_severity` each sum to `total_conflicts` and match the per-key counts of the actual `conflicts` list, and all `conflict_id` values are unique. Equivalently, any hand-constructed report violating these invariants is rejected by the model_validator.

**Validates: Requirements 7.5, 7.6, 7.7, 7.8, 7.11**

### Property 5: Detection is deterministic

*For any* pair of inventories, two independent invocations of `ConflictDetector.detect` produce the same set of conflicts — identical `conflict_id`s, `conflict_type`s, and `severity`s (the only permitted difference is `analysis_timestamp`). Severity assignment in particular is a pure function of the inputs.

**Validates: Requirements 10.6**

### Property 6: One analyzer failing never aborts the report (defensive completion)

*For any* pair of inventories and any single analyzer replaced by one that raises, `ConflictDetector.detect` still returns a valid `ConflictReport` that (a) contains all conflicts produced by the remaining analyzers and (b) contains exactly one `AnalysisWarning` naming the failed analyzer.

**Validates: Requirements 9.1, 9.3**

### Property 7: Module makes no AWS API calls (purity)

*For any* pair of inventories, `ConflictDetector.detect` completes successfully even when every boto3 client constructor and AWS call is patched to raise — demonstrating the module never touches AWS.

**Validates: Requirements 9.4**

### Property 8: Naming collision detection with correct case rules

*For any* pair of inventories, a `NAMING_COLLISION` entry is produced for a name **if and only if** that name appears on both sides under its type's comparison rule — IAM role names and Lambda function names compared case-sensitively (Lambda only within the same region), S3 bucket names compared case-insensitively — with severity `HIGH` for IAM roles, `CRITICAL` for S3 buckets, and `MEDIUM` for Lambda functions, and both resource IDs/ARNs populated. In particular, two names differing only in case collide for S3 but not for IAM roles or Lambda functions.

**Validates: Requirements 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.9, 10.2, 10.3**

### Property 9: IAM contradiction detection with correct severity

*For any* pair of inventories, the `IAMAnalyzer` produces an `IAM_CONTRADICTION` entry for an acquired role **if and only if** its (parseable) trust policy allows a wildcard principal (`"Principal": "*"` → `CRITICAL`), trusts an AWS account outside `{acquired.account_id, parent.account_id}` (→ `HIGH`), or it carries an overly permissive policy (`AdministratorAccess`/`PowerUserAccess` or an `Allow Action:* Resource:*` statement → `HIGH`); every entry includes the role name, role ARN, and the offending clause.

**Validates: Requirements 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 10.1, 10.2**

### Property 10: Security group severity classification

*For any* pair of inventories, every security group (filtered by `resource_type == "AWS::EC2::SecurityGroup"`) ingress rule allowing `0.0.0.0/0` produces a `SECURITY_GROUP_OVERLAP` entry whose severity is `CRITICAL` when the port is in the sensitive-port set {22, 3389, 3306, 5432, 1433, 27017, 6379} and `HIGH` otherwise; every such entry records the SG IDs, the rule's protocol/port/source CIDR, and the affected VPC IDs.

**Validates: Requirements 5.2, 5.3, 5.4, 5.6, 10.1, 10.2**

### Property 11: Resource quota conflict detection

*For any* pair of inventories, a `RESOURCE_QUOTA` entry (severity `MEDIUM`) is produced **if and only if** a combined count exceeds its default limit — VPCs per region > 5, Elastic IPs per region > 5, or IAM roles per account > 1000 — and each entry records the resource type, combined count, and default limit in `metadata`.

**Validates: Requirements 6.1, 6.2, 6.3, 6.4, 6.5, 10.3**

---

## Error Handling

Module 3 follows the same defensive philosophy as Module 1: the only errors that propagate are caller-actionable input problems; everything data-related degrades into a warning.

### Fatal errors (raise to caller)

| Condition | Raised | Requirement |
|-----------|--------|-------------|
| Acquired inventory fails Pydantic validation | `pydantic.ValidationError` (field path + message) | 1.1, 1.2 |
| Parent baseline fails Pydantic validation | `pydantic.ValidationError` (field path + message) | 1.1, 1.3 |
| Baseline JSON file missing/unreadable | `BaselineLoadError` (path + OS error message) | 1.7 |
| Output JSON/Markdown cannot be written | `OutputWriteError` (path + OS error message) | 8.1, 8.2 |

`BaselineLoadError` and `OutputWriteError` are thin custom exceptions defined in `conflicts.py` that wrap the underlying `OSError`/`json.JSONDecodeError` and preserve the original message and file path.

### Isolated failures (logged + recorded as `AnalysisWarning`, never raised)

| Condition | Handling | Requirement |
|-----------|----------|-------------|
| An analyzer raises any unhandled exception | `ConflictDetector` catches it, logs `error(analyzer.name, exc)`, appends one analyzer-level `AnalysisWarning`, continues with remaining analyzers | 9.1, 9.3 |
| Malformed CIDR string in a VPC/subnet | `CIDRAnalyzer` catches the `ValueError` from `ipaddress.ip_network`, logs a warning, appends an `AnalysisWarning(skipped_resource=...)`, skips that block, continues | 2.9, 9.2 |
| Trust policy not parseable as JSON / unexpected shape | `IAMAnalyzer` catches it, appends an `AnalysisWarning`, skips that role, continues | 4.7, 9.2 |
| Security group `properties` missing expected ingress keys | `SecurityGroupAnalyzer` treats the rule as absent, appends an `AnalysisWarning`, continues | 9.2 |
| Empty `vpcs` (either side) | Not an error — `CIDRAnalyzer` returns zero conflicts | 1.4, 1.5 |
| No overlapping resource types across inventories | Not an error — affected analyzers return zero conflicts; report is valid | 9.5 |

### Read-only / purity guarantee

The module imports no AWS SDK surface in its execution path. Property 7 enforces this by patching `boto3` to raise and asserting `detect()` still completes, satisfying Req 9.4. The `__main__` CLI entry point only reads JSON files and writes output artifacts — it never constructs an AWS session.

---

## Testing Strategy

### Frameworks

- **pytest >= 7.0** as the runner (per steering `tech.md`).
- **hypothesis** for property-based tests. Each property test runs a **minimum of 100 iterations** (`@settings(max_examples=100)` or higher).
- **No `moto`** is needed here — Module 3 makes no AWS calls. `moto`/`boto3` appear only in the negative purity test (Property 7), where `boto3.client` is monkeypatched to raise.
- Tests live in `tests/unit/test_conflicts.py`, mirroring the source module.

### Dual testing approach

**Unit / example tests** cover specific behaviors, structural contracts, and edge cases that are not universal:
- Input validation: valid pair → report; malformed acquired/parent → `ValidationError` with field path (Req 1.2, 1.3).
- Baseline loading: round-trip a JSON file (Req 1.6); missing file → `BaselineLoadError` (Req 1.7).
- Empty `vpcs` → zero CIDR conflicts (Req 1.4, 1.5); disjoint resource types → zero conflicts (Req 9.5).
- Malformed-CIDR skip + warning (Req 2.9); unparseable trust policy skip + warning (Req 4.7).
- Resolution-string content for CIDR, naming, SG, and quota conflicts (Req 2.6, 2.7, 3.8, 5.5, 6.6).
- SG relational rule with crafted fixtures (Req 5.1); SG extraction filter (Req 5.6).
- Schema constants and field contracts: `schema_version == "1.0"` (Req 7.1), account-ID patterns (Req 7.2), `ConflictEntry` field set (Req 7.10), enum-as-string and ISO-8601 serialization (Req 12.3, 12.4).
- **Markdown rendering** via snapshot tests: grouping by type, CRITICAL→INFO sort within a group (Req 8.3), executive summary (Req 8.4), per-conflict resolution (Req 8.5), and the empty-report "environments appear compatible" body (Req 8.6).

**Property-based tests** implement the 11 correctness properties above, one hypothesis test per property. Custom hypothesis strategies build:
- `environment_inventories(...)` — generates `EnvironmentInventory` instances with controllable VPCs/subnets (including empty lists and deliberately overlapping CIDR pools), IAM roles (with crafted trust policies), S3/Lambda/SG/EIP resources, and valid 12-digit account IDs. Strategies deliberately inject a configurable fraction of malformed CIDR strings and non-JSON trust policies so the defensive paths are exercised.
- `conflict_reports(...)` — generates valid reports (for the round-trip property) and tampered summaries (to assert the model_validator rejects them).

Each property test is tagged with a comment referencing its design property:

```python
# Feature: conflict-detection, Property 3: For any pair of inventories (a, b),
# the set of conflict_ids from detect(a, b) equals the set from detect(b, a).
@settings(max_examples=200)
@given(pair=inventory_pairs())
def test_cidr_detection_is_symmetric(pair):
    a, b = pair
    ids_ab = {c.conflict_id for c in CIDRAnalyzer().analyze(a, b)[0]}
    ids_ba = {c.conflict_id for c in CIDRAnalyzer().analyze(b, a)[0]}
    assert ids_ab == ids_ba
```

### Fixture-based regression test

`tests/fixtures/expected_conflicts.json` contains a known acquired/parent pair with **intentional CIDR overlaps** (per steering `structure.md`). A regression test loads `sample_account_data.json` (acquired) and `sample_parent_baseline.json` (parent), runs `ConflictDetector.detect`, and asserts the resulting conflict set matches `expected_conflicts.json` — verifying the analyzers detect the planted conflicts end-to-end and that ordering/IDs are stable.

### Performance smoke test (Req 11.1, 11.2)

A single timed test builds two inventories at the stated scale (500 VPCs × 50 subnets per side for CIDR; 5000 resources for the full run) and asserts `detect()` completes within the 30s / 60s budgets. This is a smoke test (1 execution), not a property test, since runtime — not output — is what's being verified.

### Property test configuration summary

- Library: **hypothesis**, not hand-rolled.
- Minimum **100 iterations** per property (CIDR symmetry and detection run at 200 given their importance).
- Each property test carries a `# Feature: conflict-detection, Property {n}: {text}` tag comment.
- One property → one property-based test.
