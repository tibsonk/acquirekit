# Design Document: Module 2 — Security Posture Assessment

## Overview

Module 2 (Security Posture Assessment) evaluates the security posture of an acquired AWS account by comparing the discovered `EnvironmentInventory` against a `SecurityBaseline` and optionally live AWS security service findings (Security Hub, GuardDuty). The output is a typed `SecurityScorecard` Pydantic v2 model serialized to both JSON (the machine contract consumed by Module 4 Merge Plan) and a Jinja2-rendered Markdown report (the human deliverable).

Module 2 follows the same architectural pattern as Module 3 (Conflict Detection): **schema → rule engine/analyzers → orchestrator → renderer → CLI**. The key difference is a **hybrid connectivity model**: the local `RuleEngine` is fully deterministic and offline (no AWS calls), while the optional `LiveFindingsCollector` retrieves active findings from Security Hub and GuardDuty via the `SessionManager`. A `ClaudeAnalyzer` handles complex findings requiring reasoning (trust policy contradictions, IAM permission chains, cross-service risk correlations).

The module is **defensive by construction**: per-resource and per-dimension fault isolation ensures that a failure in any single rule evaluation or dimension handler never aborts the remaining assessment. A degenerate scorecard (e.g., some dimensions degraded) is still valid output (Requirement 9.4).

---

## Architecture

```mermaid
graph TD
    subgraph Inputs
        INV[(EnvironmentInventory JSON<br/>from Module 1)]
        BL[(SecurityBaseline JSON<br/>acquirekit/baselines/security_baseline.json)]
    end

    subgraph Module2["Module 2: acquirekit/agent/tools/security.py"]
        operator[SecurityAssessor<br/>orchestrator]
        RE[RuleEngine<br/>8 dimensions, deterministic]
        CA[ClaudeAnalyzer<br/>complex findings via Bedrock]
        LFC[LiveFindingsCollector<br/>Security Hub + GuardDuty]
        DD[Deduplicator<br/>gap_id-based merge]
        RND[ScorecardRenderer<br/>JSON + Jinja2 Markdown]
    end

    subgraph Schema["acquirekit/outputs/schemas/scorecard_schema.py"]
        SC[SecurityScorecard]
    end

    subgraph Outputs
        JSON[(scorecard.json)]
        MD[(scorecard.md)]
    end

    INV --> operator
    BL --> operator
    operator --> RE
    operator --> CA
    operator -->|"--live flag"| LFC
    RE --> DD
    CA --> DD
    LFC --> DD
    DD --> SC
    SC --> RND
    RND --> JSON
    RND --> MD
    JSON --> M4[Module 4: Merge Plan]
```

### Component Responsibilities

| Component | Role |
|-----------|------|
| `SecurityAssessor` | Top-level orchestrator. Loads inputs, runs RuleEngine + ClaudeAnalyzer + LiveFindingsCollector, deduplicates, builds SecurityScorecard, invokes renderer. |
| `RuleEngine` | Deterministic local evaluation of 8 security dimensions against the baseline. Never calls AWS or AI. Produces `SecurityGap` entries. |
| `ClaudeAnalyzer` | Invokes Claude Sonnet on Bedrock for complex findings (trust policy contradictions, IAM chains, cross-service correlations). Parses response into `SecurityGap` entries. |
| `LiveFindingsCollector` | Retrieves active Security Hub and GuardDuty findings via SessionManager. Maps each finding to a `SecurityGap` entry. Only active when `--live` flag is set. |
| `Deduplicator` | Merges gaps from all sources by `gap_id`. When duplicates exist, retains the finding with higher severity. |
| `ScorecardRenderer` | Serializes `SecurityScorecard` to JSON via `model_dump(mode="json")` and renders Markdown via Jinja2 template. |
| `SecurityScorecard` | Pydantic v2 output schema with model_validator enforcing aggregate consistency. |

### Tiered Analysis Strategy

```
┌─────────────────────────────────────────────────────────┐
│  Tier 1: RuleEngine (always runs, offline, deterministic) │
│  - 8 dimensions × N rules per dimension                  │
│  - Severity from baseline severity_mapping               │
│  - Per-resource + per-dimension fault isolation           │
└─────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────┐
│  Tier 2: ClaudeAnalyzer (always runs, requires Bedrock)  │
│  - Trust policy contradictions                           │
│  - Complex IAM permission chains                         │
│  - Cross-service risk correlations                       │
│  - Gracefully degrades if Bedrock unavailable            │
└─────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────┐
│  Tier 3: LiveFindingsCollector (optional, --live flag)    │
│  - Security Hub active findings                          │
│  - GuardDuty active findings                             │
│  - Gracefully degrades if services unavailable           │
└─────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────┐
│  Deduplication: merge by gap_id, retain higher severity  │
└─────────────────────────────────────────────────────────┘
```

---

## Sequence Diagrams

### Top-level assessment flow

```mermaid
sequenceDiagram
    participant CLI as CLI / AgentCore
    participant operator as SecurityAssessor
    participant RE as RuleEngine
    participant CA as ClaudeAnalyzer
    participant LFC as LiveFindingsCollector
    participant DD as Deduplicator
    participant RND as ScorecardRenderer

    CLI->>operator: assess(inventory_path, baseline_path, output_dir, live=False)
    operator->>operator: load + validate EnvironmentInventory
    operator->>operator: load + validate SecurityBaseline

    operator->>RE: evaluate(inventory, baseline)
    RE-->>operator: (gaps[], warnings[])

    operator->>CA: analyze(inventory, baseline)
    alt Bedrock available
        CA-->>operator: (gaps[], warnings[])
    else Bedrock fails
        CA-->>operator: ([], [warning: degraded])
    end

    alt --live flag set
        operator->>LFC: collect(session_manager)
        alt Services available
            LFC-->>operator: (gaps[], warnings[])
        else Services unavailable
            LFC-->>operator: ([], [warning per service])
        end
    end

    operator->>DD: deduplicate(all_gaps)
    DD-->>operator: deduplicated_gaps[]

    operator->>operator: build SecurityScorecard (model_validator enforces consistency)
    operator->>RND: write_json(scorecard, output_dir)
    operator->>RND: write_markdown(scorecard, output_dir)
    RND-->>CLI: paths to scorecard.json + scorecard.md
```

### Per-dimension fault isolation in RuleEngine

```mermaid
sequenceDiagram
    participant RE as RuleEngine
    participant DIM as DimensionHandler (x8)
    participant Log as Logger

    loop for each dimension [IAM, Encryption, Network, ...]
        RE->>DIM: evaluate_dimension(inventory, baseline, dimension)
        alt dimension handler succeeds
            loop for each resource in scope
                DIM->>DIM: apply_rule(resource, baseline_rule)
                alt rule succeeds
                    DIM->>DIM: append SecurityGap if violation found
                else resource raises
                    DIM->>Log: warning(resource_id, dimension, error)
                    DIM->>DIM: append warning, skip resource, continue
                end
            end
            DIM-->>RE: (gaps[], warnings[])
        else dimension handler raises
            RE->>Log: error(dimension, exc)
            RE->>RE: append dimension-level warning, continue
        end
    end
    RE-->>RE: return (all_gaps, all_warnings)
```

---

## Components and Interfaces

### Component 1: `SecurityAssessor` (orchestrator, `acquirekit/agent/tools/security.py`)

```python
from pathlib import Path
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.scorecard_schema import SecurityScorecard

class SecurityAssessor:
    """Top-level orchestrator for Module 2. Coordinates baseline loading,
    rule engine evaluation, Claude analysis, live findings, deduplication,
    and output rendering."""

    def __init__(
        self,
        rule_engine: RuleEngine | None = None,
        claude_analyzer: ClaudeAnalyzer | None = None,
        live_collector: LiveFindingsCollector | None = None,
        renderer: ScorecardRenderer | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        """Dependency injection for testability. Defaults construct
        production instances."""

    def assess(
        self,
        inventory_path: Path,
        baseline_path: Path,
        output_dir: Path = Path("./outputs/"),
        live: bool = False,
        profile: str | None = None,
    ) -> SecurityScorecard:
        """Full assessment pipeline:
        1. Load + validate inventory and baseline
        2. Run RuleEngine (always)
        3. Run ClaudeAnalyzer (always, graceful degradation)
        4. Run LiveFindingsCollector (if live=True, graceful degradation)
        5. Deduplicate all gaps
        6. Build SecurityScorecard
        7. Render JSON + Markdown
        Returns the SecurityScorecard.
        Exit codes: 0=success, 2=input error, 3=output error."""
```

**Responsibilities:**
- Load and validate `EnvironmentInventory` from JSON path (Req 1.1, 1.3, 1.5)
- Load and validate `SecurityBaseline` from JSON path (Req 1.2, 1.4)
- Run `RuleEngine` with per-dimension fault isolation (Req 9.2)
- Run `ClaudeAnalyzer` with graceful degradation (Req 4.4)
- Run `LiveFindingsCollector` when `--live` is set (Req 5.1, 5.2)
- Deduplicate merged gaps (Req 5.7)
- Build `SecurityScorecard` (model_validator enforces consistency)
- Invoke `ScorecardRenderer` for JSON + Markdown output (Req 7.1, 7.2)
- Exit code management (Req 8.5)

### Component 2: `RuleEngine` (`acquirekit/agent/tools/security.py`)

```python
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.scorecard_schema import SecurityGap, ScorecardWarning

class RuleEngine:
    """Deterministic local evaluation engine. Evaluates resources against
    baseline rules across 8 security dimensions. Never calls AWS or AI."""

    def __init__(self, logger: logging.Logger | None = None) -> None: ...

    def evaluate(
        self,
        inventory: EnvironmentInventory,
        baseline: SecurityBaseline,
    ) -> tuple[list[SecurityGap], list[ScorecardWarning]]:
        """Evaluate all 8 dimensions. Per-dimension and per-resource fault
        isolation. Returns (gaps, warnings). Deterministic — same input
        always produces same output in same order (Req 3.5)."""

    def _evaluate_iam(
        self, inventory: EnvironmentInventory, baseline: SecurityBaseline
    ) -> list[SecurityGap]: ...

    def _evaluate_encryption(
        self, inventory: EnvironmentInventory, baseline: SecurityBaseline
    ) -> list[SecurityGap]: ...

    def _evaluate_network(
        self, inventory: EnvironmentInventory, baseline: SecurityBaseline
    ) -> list[SecurityGap]: ...

    def _evaluate_logging(
        self, inventory: EnvironmentInventory, baseline: SecurityBaseline
    ) -> list[SecurityGap]: ...

    def _evaluate_tagging(
        self, inventory: EnvironmentInventory, baseline: SecurityBaseline
    ) -> list[SecurityGap]: ...

    def _evaluate_data_protection(
        self, inventory: EnvironmentInventory, baseline: SecurityBaseline
    ) -> list[SecurityGap]: ...

    def _evaluate_incident_response(
        self, inventory: EnvironmentInventory, baseline: SecurityBaseline
    ) -> list[SecurityGap]: ...

    def _evaluate_compliance(
        self, inventory: EnvironmentInventory, baseline: SecurityBaseline
    ) -> list[SecurityGap]: ...
```

**Key algorithms:**

1. **IAM dimension** (Req 2.2):
   - Iterate `inventory.iam_roles`, inspect `trust_policy` statements for `"Principal": "*"` or `"Action": "*"` with `"Resource": "*"`.
   - Check `last_used_at` for credentials unused > 90 days.
   - Severity: `CRITICAL` for wildcard principal, `HIGH` for wildcard action/resource, `MEDIUM` for stale credentials.

2. **Encryption dimension** (Req 2.3):
   - Filter resources by type: `AWS::EC2::Volume` (check `properties.Encrypted`), `AWS::S3::Bucket` (check `properties.BucketEncryption`), `AWS::RDS::DBInstance` (check `properties.StorageEncrypted`).
   - Severity: `HIGH` for unencrypted RDS/EBS, `MEDIUM` for unencrypted S3.

3. **Network dimension** (Req 2.4):
   - Filter `AWS::EC2::SecurityGroup` resources, inspect `properties.IpPermissions` for `0.0.0.0/0` CidrIp entries.
   - Sensitive ports: 22, 3389, 3306, 5432, 1433, 27017, 6379.
   - Severity: `CRITICAL` for sensitive ports, `HIGH` for other ports.

4. **Tagging dimension** (Req 2.6):
   - From baseline, get `required_tags` list.
   - For each resource in inventory, check `tags` dict for required keys.
   - Severity from baseline `severity_mapping`.

5. **Deterministic ordering** (Req 3.5):
   - Sort gaps by `(dimension, severity_rank, gap_id)` before returning.
   - `severity_rank`: CRITICAL=0, HIGH=1, MEDIUM=2, LOW=3, INFO=4.

### Component 3: `ClaudeAnalyzer` (`acquirekit/agent/tools/security.py`)

```python
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.scorecard_schema import SecurityGap, ScorecardWarning

class ClaudeAnalyzer:
    """Invokes Claude Sonnet on Bedrock for complex security findings
    requiring reasoning. Gracefully degrades if Bedrock is unavailable."""

    MODEL_ID: str = "anthropic.claude-sonnet-4-20250514"
    TIMEOUT_SECONDS: int = 60

    def __init__(
        self,
        session_manager: SessionManager | None = None,
        logger: logging.Logger | None = None,
    ) -> None: ...

    def analyze(
        self,
        inventory: EnvironmentInventory,
        baseline: SecurityBaseline,
    ) -> tuple[list[SecurityGap], list[ScorecardWarning]]:
        """Identify complex findings and invoke Claude for analysis.
        Returns (gaps, warnings). On Bedrock failure, returns ([], [warning])."""

    def _build_prompt(
        self,
        inventory: EnvironmentInventory,
        baseline: SecurityBaseline,
    ) -> tuple[str, str]:
        """Build (system_prompt, user_prompt). System prompt enforces
        read-only semantics (Req 10.3). User prompt contains only the
        relevant subset of inventory data (Req 4.2)."""

    def _extract_relevant_subset(
        self, inventory: EnvironmentInventory
    ) -> dict:
        """Extract only IAM roles with complex trust policies, cross-account
        references, and security-relevant resource configurations.
        Minimizes token consumption (Req 4.2)."""

    def _parse_response(self, response_text: str) -> list[SecurityGap]:
        """Parse Claude's JSON response into SecurityGap entries.
        All required fields must be populated (Req 4.3)."""
```

**Prompt Strategy:**

The system prompt enforces:
1. Read-only semantics — no mutation recommendations for immediate execution (Req 10.3, 4.5)
2. Structured JSON output format matching `SecurityGap` field schema
3. Focus areas: trust policy contradictions, IAM permission chains, cross-service correlations

```python
SYSTEM_PROMPT = """You are a security assessment analyst. Your role is READ-ONLY.
You must NEVER recommend actions that require write access to the acquired account
for immediate execution. All remediation recommendations are advisory for future
planning only.

Analyze the provided IAM trust policies, cross-account references, and security
configurations for:
1. Trust policy contradictions (conflicting Allow/Deny across roles)
2. Complex IAM permission chains (role chaining, privilege escalation paths)
3. Cross-service risk correlations (e.g., public S3 + overly permissive IAM)

Respond with a JSON array of findings. Each finding must include:
- dimension: one of [IAM, Encryption, Network, Logging, Tagging, DataProtection, IncidentResponse, Compliance]
- finding: human-readable description of the issue
- severity: one of [CRITICAL, HIGH, MEDIUM, LOW, INFO]
- current_state: what was found
- required_state: what the baseline or best practice expects
- remediation: specific actionable recommendation (advisory only)
- estimated_effort_hours: positive float
"""
```

**Relevant subset extraction** (Req 4.2):
- Only IAM roles with non-trivial trust policies (more than single-service principal)
- Cross-account references
- Security groups with complex rule sets
- Estimated token budget: ~4000 tokens input, leaving room for analysis output

### Component 4: `LiveFindingsCollector` (`acquirekit/agent/tools/security.py`)

```python
from acquirekit.agent.session import SessionManager
from acquirekit.outputs.schemas.scorecard_schema import SecurityGap, ScorecardWarning

class LiveFindingsCollector:
    """Retrieves active findings from Security Hub and GuardDuty via
    SessionManager. Only active when --live flag is set."""

    def __init__(
        self,
        session_manager: SessionManager,
        logger: logging.Logger | None = None,
    ) -> None: ...

    def collect(self) -> tuple[list[SecurityGap], list[ScorecardWarning]]:
        """Retrieve and map findings from both services.
        Graceful degradation per service (Req 5.5, 5.6)."""

    def _collect_security_hub(self) -> list[SecurityGap]:
        """Call securityhub:GetFindings with filter for ACTIVE findings.
        Map each finding to a SecurityGap (Req 5.3)."""

    def _collect_guardduty(self) -> list[SecurityGap]:
        """Call guardduty:ListDetectors + guardduty:ListFindings +
        guardduty:GetFindings. Map severity (Req 5.4)."""

    @staticmethod
    def _map_hub_severity(label: str) -> Severity:
        """Map Security Hub severity label (CRITICAL, HIGH, MEDIUM, LOW,
        INFORMATIONAL) to shared Severity enum."""

    @staticmethod
    def _map_guardduty_severity(severity: float) -> Severity:
        """Map GuardDuty numeric severity (0-8.9) to shared Severity enum.
        7.0-8.9 → CRITICAL, 4.0-6.9 → HIGH, 2.0-3.9 → MEDIUM,
        0.1-1.9 → LOW, 0 → INFO."""

    @staticmethod
    def _map_hub_dimension(product_name: str, type_str: str) -> str:
        """Map Security Hub finding type to SecurityDimension.
        Uses prefix matching on finding type hierarchy."""
```

**Severity mapping for GuardDuty:**
| GuardDuty range | Mapped Severity |
|-----------------|-----------------|
| 7.0 – 8.9 | CRITICAL |
| 4.0 – 6.9 | HIGH |
| 2.0 – 3.9 | MEDIUM |
| 0.1 – 1.9 | LOW |
| 0 | INFO |

### Component 5: Deduplication Algorithm

```python
def deduplicate_gaps(gaps: list[SecurityGap]) -> list[SecurityGap]:
    """Merge gaps from all sources by gap_id. When the same gap_id appears
    from multiple sources (RuleEngine + live), retain the finding with the
    higher severity (Req 5.7).

    Algorithm:
    1. Group gaps by gap_id into a dict[str, list[SecurityGap]]
    2. For each group:
       a. If single entry → keep as-is
       b. If multiple entries → retain the one with highest severity
          (CRITICAL > HIGH > MEDIUM > LOW > INFO)
    3. Return the deduplicated list in deterministic order

    The severity ranking is:
    CRITICAL=0, HIGH=1, MEDIUM=2, LOW=3, INFO=4
    Lower rank = higher severity = retained.
    """
```

**Gap ID generation** (Req 12.4):

```python
import hashlib

_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

def generate_gap_id(dimension: str, resource_id: str, check_type: str) -> str:
    """Produce a deterministic, collision-resistant gap_id.

    The ID is a SHA-256 hex digest (first 16 chars) of the concatenation:
        dimension + "|" + resource_id + "|" + check_type

    This ensures:
    - Same (dimension, resource_id, check_type) → same gap_id across runs
    - Different tuples → different gap_ids (collision-resistant)
    - The pipe separator prevents ambiguity between fields
    """
    content = f"{dimension}|{resource_id}|{check_type}"
    return hashlib.sha256(content.encode()).hexdigest()[:16]
```

### Component 6: `ScorecardRenderer` (`acquirekit/agent/tools/security.py`)

```python
from pathlib import Path
from acquirekit.outputs.schemas.scorecard_schema import SecurityScorecard

class ScorecardRenderer:
    """Renders SecurityScorecard to JSON and Markdown outputs."""

    def __init__(self, template_dir: Path | None = None) -> None:
        """template_dir defaults to acquirekit/outputs/templates/."""

    def write_json(self, scorecard: SecurityScorecard, output_dir: Path) -> Path:
        """Write scorecard as JSON using model_dump(mode='json').
        Ensures enum values are bare strings, timestamps are ISO 8601.
        Returns path to written file (Req 7.1, 6.8)."""

    def write_markdown(self, scorecard: SecurityScorecard, output_dir: Path) -> Path:
        """Render scorecard_template.md via Jinja2.
        Uses model_dump(mode='json') for template data (Req 7.4).
        Returns path to written file (Req 7.2)."""
```

**Markdown template structure** (Req 7.3):
1. Executive summary (total gaps, breakdown by severity, overall risk rating)
2. Findings grouped by dimension (8 sections)
3. Findings grouped by severity (CRITICAL → INFO)
4. Remediation priority list (sorted by severity then estimated_effort_hours ascending)

---

## Data Models

### SecurityBaseline JSON Schema (`acquirekit/baselines/security_baseline.json`)

```json
{
  "schema_version": "1.0",
  "dimensions": {
    "IAM": {
      "rules": [
        {
          "check_type": "wildcard_actions",
          "description": "Detect policies with Action: '*'",
          "severity": "CRITICAL",
          "required_state": "No IAM policies should use wildcard actions"
        },
        {
          "check_type": "wildcard_resources",
          "description": "Detect policies with Resource: '*'",
          "severity": "HIGH",
          "required_state": "Policies should specify explicit resource ARNs"
        },
        {
          "check_type": "mfa_enforcement",
          "description": "IAM users must have MFA enabled",
          "severity": "HIGH",
          "required_state": "All IAM users have MFA enabled"
        },
        {
          "check_type": "stale_credentials",
          "description": "Credentials unused for >90 days",
          "severity": "MEDIUM",
          "required_state": "All credentials used within 90 days or deactivated"
        }
      ]
    },
    "Encryption": {
      "rules": [
        {
          "check_type": "ebs_encryption",
          "description": "EBS volumes must be encrypted",
          "severity": "HIGH",
          "required_state": "All EBS volumes encrypted with KMS"
        },
        {
          "check_type": "s3_encryption",
          "description": "S3 buckets must have default encryption",
          "severity": "MEDIUM",
          "required_state": "All S3 buckets have default encryption enabled"
        },
        {
          "check_type": "rds_encryption",
          "description": "RDS instances must have storage encryption",
          "severity": "HIGH",
          "required_state": "All RDS instances have StorageEncrypted=true"
        }
      ]
    },
    "Network": {
      "rules": [
        {
          "check_type": "unrestricted_ingress_sensitive",
          "description": "No 0.0.0.0/0 on sensitive ports",
          "severity": "CRITICAL",
          "sensitive_ports": [22, 3389, 3306, 5432, 1433, 27017, 6379]
        },
        {
          "check_type": "unrestricted_ingress_other",
          "description": "No 0.0.0.0/0 on other ports",
          "severity": "HIGH"
        }
      ]
    },
    "Logging": {
      "rules": [
        {
          "check_type": "cloudtrail_enabled",
          "description": "CloudTrail must be enabled",
          "severity": "CRITICAL"
        },
        {
          "check_type": "vpc_flow_logs",
          "description": "VPCs must have Flow Logs configured",
          "severity": "HIGH"
        }
      ]
    },
    "Tagging": {
      "required_tags": ["Environment", "Owner", "CostCenter"],
      "rules": [
        {
          "check_type": "missing_required_tags",
          "description": "Resources must have required tags",
          "severity": "LOW"
        }
      ]
    },
    "DataProtection": {
      "rules": [
        {
          "check_type": "s3_public_access",
          "description": "S3 buckets must not have public access",
          "severity": "CRITICAL"
        },
        {
          "check_type": "s3_wildcard_principal",
          "description": "S3 bucket policies must not grant wildcard principals",
          "severity": "HIGH"
        }
      ]
    },
    "IncidentResponse": {
      "rules": [
        {
          "check_type": "guardduty_enabled",
          "description": "GuardDuty must be enabled",
          "severity": "HIGH"
        },
        {
          "check_type": "security_hub_enabled",
          "description": "Security Hub must be active",
          "severity": "HIGH"
        }
      ]
    },
    "Compliance": {
      "rules": [
        {
          "check_type": "config_recording",
          "description": "AWS Config must be recording",
          "severity": "HIGH"
        },
        {
          "check_type": "trusted_advisor",
          "description": "Trusted Advisor checks must be accessible",
          "severity": "MEDIUM"
        }
      ]
    }
  }
}
```

### SecurityBaseline Internal Representation

```python
from pydantic import BaseModel, ConfigDict, Field
from acquirekit.outputs.schemas.inventory_schema import Severity

class BaselineRule(BaseModel):
    """A single security rule in the baseline."""
    model_config = ConfigDict(extra="forbid")

    check_type: str = Field(..., min_length=1,
        description="Rule identifier, e.g., 'wildcard_actions'.")
    description: str = Field(..., min_length=1,
        description="Human-readable description of what is checked.")
    severity: Severity = Field(...,
        description="Severity to assign when this rule is violated.")
    required_state: str = Field(default="",
        description="What the baseline expects.")
    sensitive_ports: list[int] = Field(default_factory=list,
        description="For network rules: ports considered sensitive.")

class DimensionBaseline(BaseModel):
    """Rules for one security dimension."""
    model_config = ConfigDict(extra="forbid")

    rules: list[BaselineRule] = Field(default_factory=list)
    required_tags: list[str] = Field(default_factory=list,
        description="For Tagging dimension: required tag keys.")

class SecurityBaseline(BaseModel):
    """The full security baseline loaded from JSON."""
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0")
    dimensions: dict[str, DimensionBaseline] = Field(
        default_factory=dict,
        description="Keyed by SecurityDimension value.")
```

### SecurityScorecard Schema (`acquirekit/outputs/schemas/scorecard_schema.py`)

```python
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from acquirekit.outputs.schemas.inventory_schema import Severity


class SecurityDimension(str, Enum):
    """The eight assessment dimensions. Inherits from str so JSON
    serialization is the bare string."""
    IAM = "IAM"
    ENCRYPTION = "Encryption"
    NETWORK = "Network"
    LOGGING = "Logging"
    TAGGING = "Tagging"
    DATA_PROTECTION = "DataProtection"
    INCIDENT_RESPONSE = "IncidentResponse"
    COMPLIANCE = "Compliance"


class SecurityGap(BaseModel):
    """A single security finding (Req 6.3, 12.1-12.4)."""
    model_config = ConfigDict(extra="forbid")

    gap_id: str = Field(..., min_length=1,
        description="Deterministic ID from hash(dimension|resource_id|check_type).")
    dimension: SecurityDimension = Field(...,
        description="Which of the 8 security dimensions this gap belongs to.")
    finding: str = Field(..., min_length=1,
        description="Human-readable description of the security gap.")
    severity: Severity = Field(...,
        description="Impact rating reusing the shared Severity enum.")
    current_state: str = Field(..., min_length=1,
        description="What the assessment actually found.")
    required_state: str = Field(..., min_length=1,
        description="What the baseline or best practice expects.")
    remediation: str = Field(..., min_length=1,
        description="Specific, actionable recommendation.")
    estimated_effort_hours: float = Field(..., gt=0,
        description="Estimated person-hours to remediate.")
    resource_id: str = Field(default="",
        description="Resource ID/ARN that triggered this gap; '' for account-level.")
    metadata: dict[str, Any] = Field(default_factory=dict,
        description="Check-type-specific data.")


class ScorecardSummary(BaseModel):
    """Aggregate counts (Req 6.4)."""
    model_config = ConfigDict(extra="forbid")

    total_gaps: int = Field(..., ge=0)
    gaps_by_dimension: dict[SecurityDimension, int] = Field(default_factory=dict)
    gaps_by_severity: dict[Severity, int] = Field(default_factory=dict)


class ScorecardWarning(BaseModel):
    """One degraded/skipped evaluation (Req 9.3)."""
    model_config = ConfigDict(extra="forbid")

    dimension: str = Field(..., min_length=1,
        description="Dimension or component that degraded.")
    message: str = Field(..., min_length=1,
        description="What went wrong.")
    resources_skipped: int = Field(default=0,
        description="Count of resources skipped due to this failure.")


class SecurityScorecard(BaseModel):
    """Module 2 output — the contract consumed by Module 4 (Req 6)."""
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0")
    account_id: str = Field(..., pattern=r"^\d{12}$",
        description="12-digit AWS account ID of the assessed account.")
    assessment_timestamp: datetime = Field(...,
        description="UTC timestamp when assessment ran.")
    inventory_path: str = Field(..., min_length=1,
        description="Path to the inventory JSON that was assessed.")
    baseline_path: str = Field(..., min_length=1,
        description="Path to the baseline JSON used.")
    gaps: list[SecurityGap] = Field(default_factory=list)
    summary: ScorecardSummary = Field(...)
    warnings: list[ScorecardWarning] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_aggregate_consistency(self) -> Self:
        """Enforce SecurityScorecard correctness invariants (Req 6.5):
        1. summary.total_gaps == len(gaps)
        2. gaps_by_dimension values match actual per-dimension counts
        3. gaps_by_severity values match actual per-severity counts
        4. All gap_id values are unique
        """
        # Invariant 1
        if self.summary.total_gaps != len(self.gaps):
            raise ValueError(
                f"summary.total_gaps ({self.summary.total_gaps}) "
                f"!= len(gaps) ({len(self.gaps)})"
            )

        # Invariant 2
        expected_by_dim: dict[SecurityDimension, int] = {}
        for gap in self.gaps:
            expected_by_dim[gap.dimension] = expected_by_dim.get(gap.dimension, 0) + 1
        if self.summary.gaps_by_dimension != expected_by_dim:
            raise ValueError(
                f"gaps_by_dimension mismatch: got {self.summary.gaps_by_dimension!r}, "
                f"expected {expected_by_dim!r}"
            )

        # Invariant 3
        expected_by_sev: dict[Severity, int] = {}
        for gap in self.gaps:
            expected_by_sev[gap.severity] = expected_by_sev.get(gap.severity, 0) + 1
        if self.summary.gaps_by_severity != expected_by_sev:
            raise ValueError(
                f"gaps_by_severity mismatch: got {self.summary.gaps_by_severity!r}, "
                f"expected {expected_by_sev!r}"
            )

        # Invariant 4 — unique gap_ids
        seen: set[str] = set()
        for gap in self.gaps:
            if gap.gap_id in seen:
                raise ValueError(f"duplicate gap_id: {gap.gap_id!r}")
            seen.add(gap.gap_id)

        return self
```

---

## Error Handling

### Exception Hierarchy

```python
class BaselineLoadError(Exception):
    """Raised when the SecurityBaseline JSON cannot be loaded.
    Includes the file path and OS-level error message."""

class OutputWriteError(Exception):
    """Raised when scorecard JSON or Markdown cannot be written.
    Includes the target path and OS-level error message."""
```

### Fault Isolation Strategy

| Failure scope | Handling | User impact |
|---------------|----------|-------------|
| Single resource evaluation | Log warning, skip resource, continue dimension | Partial dimension results |
| Entire dimension handler | Log error, record ScorecardWarning, continue | Missing dimension in output |
| ClaudeAnalyzer (Bedrock failure) | Log error, record ScorecardWarning, continue | No complex findings, RuleEngine findings still present |
| Security Hub unavailable | Log warning, record SecurityGap in IncidentResponse, continue | No live SH findings |
| GuardDuty unavailable | Log warning, record SecurityGap in IncidentResponse, continue | No live GD findings |
| All 8 dimensions fail | Produce empty gaps + 8 warnings, exit code 0 | Fully degraded but valid scorecard |
| Inventory file missing/malformed | Exit code 2, descriptive error log | Cannot proceed |
| Baseline file missing/malformed | Exit code 2, descriptive error log | Cannot proceed |
| Output directory not writable | Exit code 3, descriptive error log | Cannot write results |

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success (including partial degradation) |
| 2 | Input error (missing, unreadable, or malformed inventory/baseline) |
| 3 | Output error (cannot write to output directory) |

---

## CLI Interface

```
python -m acquirekit.agent.tools.security \
    --inventory <path/to/inventory.json> \
    --baseline <path/to/security_baseline.json> \
    [--output-dir ./outputs/] \
    [--live] \
    [--profile <aws-profile-name>]
```

| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `--inventory` | Yes | — | Path to EnvironmentInventory JSON from Module 1 |
| `--baseline` | Yes | — | Path to SecurityBaseline JSON |
| `--output-dir` | No | `./outputs/` | Directory for scorecard.json and scorecard.md |
| `--live` | No | False | Enable hybrid mode (Security Hub + GuardDuty retrieval) |
| `--profile` | No | None | AWS profile name for SessionManager (live mode only) |

```python
def main() -> None:
    """CLI entry point for standalone Module 2 invocation."""
    parser = argparse.ArgumentParser(
        description="Module 2: Security Posture Assessment"
    )
    parser.add_argument("--inventory", type=Path, required=True,
        help="Path to EnvironmentInventory JSON")
    parser.add_argument("--baseline", type=Path, required=True,
        help="Path to SecurityBaseline JSON")
    parser.add_argument("--output-dir", type=Path, default=Path("./outputs/"),
        help="Output directory (default: ./outputs/)")
    parser.add_argument("--live", action="store_true",
        help="Enable hybrid mode with Security Hub + GuardDuty")
    parser.add_argument("--profile", type=str, default=None,
        help="AWS profile name for live mode")

    args = parser.parse_args()
    assessor = SecurityAssessor()

    try:
        assessor.assess(
            inventory_path=args.inventory,
            baseline_path=args.baseline,
            output_dir=args.output_dir,
            live=args.live,
            profile=args.profile,
        )
        sys.exit(0)
    except (FileNotFoundError, ValidationError, BaselineLoadError) as exc:
        logger.error("Input error: %s", exc)
        sys.exit(2)
    except OutputWriteError as exc:
        logger.error("Output error: %s", exc)
        sys.exit(3)


if __name__ == "__main__":
    main()
```

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Dimension Coverage Completeness

*For any* valid `EnvironmentInventory` and `SecurityBaseline`, the `RuleEngine` SHALL attempt evaluation of all eight security dimensions (IAM, Encryption, Network, Logging, Tagging, DataProtection, IncidentResponse, Compliance), and every dimension referenced in the baseline SHALL be a recognized `SecurityDimension` enum member.

**Validates: Requirements 1.2, 2.1**

### Property 2: Rule Violation Detection

*For any* resource in the inventory that violates a rule defined in the `SecurityBaseline` (e.g., an IAM role with `Action: "*"`, an unencrypted EBS volume, a security group with `0.0.0.0/0` on port 22, or a resource missing a required tag), the `RuleEngine` SHALL produce at least one `SecurityGap` entry in the corresponding dimension with severity matching the baseline's severity mapping for that check type.

**Validates: Requirements 2.2, 2.3, 2.4, 2.6, 2.7**

### Property 3: SecurityGap Field Completeness

*For any* `SecurityGap` produced by the `RuleEngine` or `ClaudeAnalyzer`, all required fields SHALL be populated with valid values: `dimension` is a valid `SecurityDimension`, `finding` is non-empty, `severity` is a valid `Severity`, `current_state` is non-empty, `required_state` is non-empty, `remediation` is non-empty, and `estimated_effort_hours` is a positive float greater than zero.

**Validates: Requirements 3.2, 12.1, 12.2, 12.3**

### Property 4: RuleEngine Determinism

*For any* given `EnvironmentInventory` and `SecurityBaseline`, running the `RuleEngine.evaluate()` method twice SHALL produce identical results — same `SecurityGap` entries in the same order with the same severity assignments and the same `gap_id` values.

**Validates: Requirements 3.3, 3.5**

### Property 5: Fault Isolation Preserves Partial Results

*For any* inventory containing N valid resources and M malformed resources within a dimension, the `RuleEngine` SHALL produce gaps for the N valid resources and append M warnings (one per skipped resource). Furthermore, *for any* set of K dimensions where K < 8 raise unhandled exceptions, the `SecurityAssessor` SHALL still produce gaps from the remaining (8-K) dimensions and include exactly K dimension-level warnings.

**Validates: Requirements 3.4, 9.1, 9.2, 9.3**

### Property 6: Deterministic Gap ID Generation

*For any* given tuple `(dimension, resource_id, check_type)`, the `generate_gap_id` function SHALL produce the same `gap_id` string across repeated invocations. Furthermore, *for any* two distinct tuples, the generated `gap_id` values SHALL differ (collision resistance via SHA-256 truncation).

**Validates: Requirements 12.4**

### Property 7: Deduplication Retains Higher Severity

*For any* list of `SecurityGap` entries where two or more gaps share the same `gap_id` but differ in severity, the `deduplicate_gaps` function SHALL retain exactly one gap per unique `gap_id`, and that retained gap SHALL have the highest severity among all entries with that `gap_id` (where CRITICAL > HIGH > MEDIUM > LOW > INFO).

**Validates: Requirements 5.7**

### Property 8: Live Finding Mapping Completeness

*For any* valid Security Hub finding with a severity label, the `_map_hub_severity` function SHALL produce a valid `Severity` enum value. *For any* valid GuardDuty finding with a numeric severity in [0, 8.9], the `_map_guardduty_severity` function SHALL produce a valid `Severity` enum value according to the defined range mapping.

**Validates: Requirements 5.3, 5.4**

### Property 9: Claude Response Parsing

*For any* valid JSON response from Claude matching the expected schema (array of finding objects with dimension, finding, severity, current_state, required_state, remediation, estimated_effort_hours), the `_parse_response` method SHALL produce one `SecurityGap` entry per finding with all required fields populated and no data loss.

**Validates: Requirements 4.3**

### Property 10: Aggregate Consistency (Model Validator)

*For any* `SecurityScorecard` instance, the model validator SHALL enforce: (a) `summary.total_gaps == len(gaps)`, (b) `gaps_by_dimension[d]` equals the count of gaps with `dimension == d` for every key `d`, (c) `gaps_by_severity[s]` equals the count of gaps with `severity == s` for every key `s`, and (d) all `gap_id` values in the `gaps` list are unique. Constructing a `SecurityScorecard` with inconsistent values SHALL raise a `ValidationError`.

**Validates: Requirements 6.4, 6.5**

### Property 11: Serialization Round-Trip

*For any* valid `SecurityScorecard`, serializing to JSON via `model_dump_json()` and deserializing back via `SecurityScorecard.model_validate_json(...)` SHALL produce an equivalent object. Additionally, the JSON output SHALL contain enum values as bare strings (e.g., `"HIGH"` not `"Severity.HIGH"`) and timestamps as ISO 8601 UTC strings.

**Validates: Requirements 6.8, 7.1**

### Property 12: Markdown Rendering Completeness

*For any* `SecurityScorecard` containing at least one `SecurityGap`, the rendered Markdown output SHALL contain sections for: an executive summary, findings grouped by dimension, findings grouped by severity, and a remediation priority list. Every gap's `finding` text SHALL appear in the output.

**Validates: Requirements 7.3**
