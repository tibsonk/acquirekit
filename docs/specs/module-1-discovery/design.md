# Design Document: Module 1 — Discovery

## Overview

Module 1 (Discovery) is the foundation of AcquireKit's Phase 1 MVP. It performs a **strictly read-only** scan of an acquired AWS account via a cross-account IAM role (with ExternalId), enumerates resources across **all enabled regions**, and emits a single typed `EnvironmentInventory` artifact. The artifact is serialized to both JSON (machine contract for Modules 2, 3, and 4) and a Jinja2-rendered Markdown report (human deliverable).

The module is **defensive by construction**: any single resource fetch, region, or service that fails (permissions, throttling, regional unavailability) is logged as a `PartialDataWarning` and the scan continues. A scan never aborts because of a single failure — the only fatal errors are the initial AssumeRole and an inability to list enabled regions.

The module is **dual-invocable**: as a Bedrock AgentCore action group (Lambda handler `lambda_handler`) and as a standalone CLI (`python -m src.agent.tools.discovery`). Both entry points share the same core scanner.

---

## Architecture

```mermaid
graph TD
    subgraph Parent["Parent AWS Account"]
        AC[Bedrock AgentCore Agent]
        L[Lambda: acquirekit-discovery]
        CLI[CLI: python -m src.agent.tools.discovery]
        AC -->|action group invoke| L
        L --> SC[DiscoveryScanner]
        CLI --> SC
        SC --> SM[SessionManager<br/>STS AssumeRole + ExternalId]
        SC --> R[Renderer<br/>Pydantic JSON + Jinja2 MD]
    end

    subgraph Acquired["Acquired AWS Account (read-only role)"]
        Role[AcquireKitReadOnlyRole]
        EC2[EC2 / VPC]
        S3[S3]
        RDS[RDS]
        IAM[IAM]
        LMB[Lambda]
        ECS[ECS / EKS]
        CFN[CloudFormation]
        CFG[Config / Resource Explorer]
        CE[Cost Explorer]
    end

    SM -->|sts:AssumeRole<br/>ExternalId| Role
    Role -.->|read-only API calls| EC2
    Role -.-> S3
    Role -.-> RDS
    Role -.-> IAM
    Role -.-> LMB
    Role -.-> ECS
    Role -.-> CFN
    Role -.-> CFG
    Role -.-> CE

    R --> JSON[(inventory.json)]
    R --> MD[(inventory.md)]

    JSON --> M2[Module 2: Security]
    JSON --> M3[Module 3: Conflicts]
    JSON --> M4[Module 4: Merge Plan]
```

### Component responsibilities at a glance

| Component | Role |
|-----------|------|
| `SessionManager` | Owns STS AssumeRole, ExternalId, 1-hour session expiry, lazy refresh, per-region/per-service `boto3.client` factory |
| `DiscoveryScanner` | Orchestrates the scan: enumerates enabled regions, fans out per-region collectors, aggregates results |
| `ResourceCollector` (one per service) | Encapsulates the API calls for a single service (ec2, s3, rds, iam, lambda, ecs, eks, cloudformation, config, ce, resource-explorer-2) |
| `EnvironmentInventory` (Pydantic model) | The contract output — every consumer reads through this schema |
| `Renderer` | Serializes `EnvironmentInventory` to JSON and to Markdown via Jinja2 |
| `lambda_handler` / `cli_main` | Entry points; both call into `DiscoveryScanner.run(...)` |

---

## Sequence Diagrams

### Top-level scan flow

```mermaid
sequenceDiagram
    participant Caller as Caller (Agent or CLI)
    participant Scan as DiscoveryScanner
    participant Sess as SessionManager
    participant STS as AWS STS
    participant Coll as Collectors (per service)
    participant API as Acquired Account APIs
    participant Out as Renderer

    Caller->>Scan: run(account_id, role_arn, external_id)
    Scan->>Sess: assume(role_arn, external_id)
    Sess->>STS: AssumeRole(RoleArn, ExternalId, Duration=3600)
    STS-->>Sess: temporary credentials (1h)
    Sess-->>Scan: session ready

    Scan->>Sess: client("account", region="us-east-1")
    Sess-->>Scan: account_client
    Scan->>API: account.list_regions(filter=enabled)
    API-->>Scan: [enabled regions]

    loop for each enabled region
        Scan->>Coll: collect_region(region)
        Coll->>Sess: client(service, region)
        Sess-->>Coll: service_client (refresh if expiring)
        Coll->>API: Describe* / List* (paginated)
        API-->>Coll: pages
        Coll-->>Scan: list[ResourceEntry] + warnings
    end

    Scan->>Coll: collect_global() (IAM, S3 list, Cost Explorer, Org refs)
    Coll-->>Scan: list[ResourceEntry] + warnings

    Scan->>Scan: aggregate → EnvironmentInventory
    Scan->>Out: render_json + render_markdown
    Out-->>Caller: paths to inventory.json + inventory.md
```

### Per-resource defensive error handling

```mermaid
sequenceDiagram
    participant Coll as Collector
    participant API as AWS API
    participant Log as Logger
    participant Inv as Inventory

    Coll->>API: DescribeInstances(NextToken=...)
    alt success
        API-->>Coll: page of instances
        Coll->>Inv: append ResourceEntry list
    else AccessDenied / UnauthorizedOperation
        API-->>Coll: ClientError
        Coll->>Log: warn(service, region, "permission denied")
        Coll->>Inv: append PartialDataWarning
        Note over Coll: continue with next page or service
    else Throttling / RequestLimitExceeded
        API-->>Coll: ClientError
        Coll->>Coll: exponential backoff + jitter (boto3 standard retry)
        Coll->>API: retry
    else InvalidClientTokenId / ExpiredToken
        API-->>Coll: ClientError
        Coll->>Coll: signal SessionManager to re-assume
        Coll->>API: retry with refreshed creds
    else other unexpected error
        API-->>Coll: Exception
        Coll->>Log: error(service, region, exception)
        Coll->>Inv: append PartialDataWarning
        Note over Coll: continue scan
    end
```

---

## Components and Interfaces

### Component 1: `SessionManager` (`src/agent/session.py`)

**Purpose**: Single source of cross-account boto3 clients. Owns the STS AssumeRole lifecycle, ExternalId handling, and session refresh. Used by every collector.

**Interface**:
```python
from typing import Protocol, Any
from datetime import datetime
import boto3

class SessionManager(Protocol):
    """Manages a cross-account STS-assumed session and produces boto3 clients."""

    def assume(self, role_arn: str, external_id: str, session_name: str = "AcquireKitDiscovery") -> None:
        """Perform sts:AssumeRole. Idempotent — re-assumes if no live session."""

    def client(self, service: str, region: str | None = None) -> Any:
        """Return a boto3 client for the given service/region using current creds.
        Refreshes the underlying session if credentials are within 5 minutes of expiry.
        For global services (iam, s3 control, ce, organizations), region may be None.
        """

    def is_expired(self, skew_seconds: int = 300) -> bool:
        """True if current credentials expire within `skew_seconds`."""

    @property
    def account_id(self) -> str:
        """The AWS account ID of the currently assumed session (target account)."""

    @property
    def expires_at(self) -> datetime:
        """UTC timestamp when current credentials expire."""
```

**Responsibilities**:
- Call `sts:AssumeRole` with `ExternalId`, `DurationSeconds=3600`, and a deterministic session name including a timestamp.
- Cache the assumed session and produce `boto3.client(service, region, aws_access_key_id=..., aws_secret_access_key=..., aws_session_token=...)` on demand.
- Auto-refresh the session when it is within 5 minutes of expiry (or when an `ExpiredToken` is observed).
- Configure boto3 with `Config(retries={"mode": "standard", "max_attempts": 5})` so that throttling is handled by the SDK.
- Never hold long-lived parent-account credentials beyond what AgentCore/Lambda already provides via the execution role.

**Constraints**:
- This is the **only** module that calls `sts.assume_role`. All other code must use `SessionManager.client(...)`.
- Never logs the `aws_session_token` or `aws_secret_access_key`.

---

### Component 2: `DiscoveryScanner` (`src/agent/tools/discovery.py`)

**Purpose**: Orchestrates the full inventory scan. Enumerates enabled regions, dispatches per-region and global collectors, aggregates results, builds the `EnvironmentInventory`.

**Interface**:
```python
from pydantic import BaseModel
from src.outputs.schemas.inventory_schema import EnvironmentInventory

class DiscoveryRequest(BaseModel):
    target_account_id: str
    role_arn: str
    external_id: str
    regions: list[str] | None = None       # None = all enabled regions
    output_dir: str = "./outputs"
    include_cost_data: bool = True
    cost_lookback_months: int = 3

class DiscoveryResult(BaseModel):
    inventory: EnvironmentInventory
    json_path: str
    markdown_path: str
    duration_seconds: float
    warnings: list[str]                     # human-readable summary

class DiscoveryScanner:
    def __init__(self, session: "SessionManager", logger=None) -> None: ...

    def run(self, request: DiscoveryRequest) -> DiscoveryResult:
        """Execute the full scan. Never raises for per-resource failures.
        Raises only on: AssumeRole failure, inability to list regions, output write failure.
        """

    def list_enabled_regions(self) -> list[str]:
        """Return enabled region codes for the assumed account."""
```

**Responsibilities**:
- Validate the request (account ID format, ARN shape, ExternalId non-empty).
- Drive the `SessionManager` to assume the cross-account role.
- Enumerate enabled regions via `account.list_regions(RegionOptStatusContains=['ENABLED','ENABLED_BY_DEFAULT'])` (or fall back to `ec2.describe_regions(AllRegions=False)` when `account` API is unavailable).
- Fan out per-region collectors **sequentially** in MVP (deterministic, simple); the design leaves a hook for `concurrent.futures.ThreadPoolExecutor` in Phase 2.
- Run global collectors once: IAM (global), S3 ListBuckets (global, then per-bucket region/policy/encryption), Cost Explorer (us-east-1), Organizations refs, Resource Explorer aggregator.
- Produce a final `EnvironmentInventory` Pydantic model.
- Hand off to `Renderer` for JSON + Markdown output.

---

### Component 3: `ResourceCollector` family (`src/agent/tools/discovery.py`)

**Purpose**: Each collector owns one AWS service surface. Collectors are small, testable, and isolated so moto can mock them individually.

**Common Interface**:
```python
from typing import Protocol
from src.outputs.schemas.inventory_schema import ResourceEntry, PartialDataWarning

class RegionalCollector(Protocol):
    service_name: str

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect all resources of this service in this region.
        Catches all per-resource errors, returns warnings for any failures.
        """

class GlobalCollector(Protocol):
    service_name: str

    def collect(self) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect all resources of this service (no region scoping)."""
```

**Concrete collectors (one class each)**:

| Collector | Scope | API calls |
|-----------|-------|-----------|
| `Ec2InstanceCollector` | regional | `ec2.describe_instances` (paginated) |
| `VpcCollector` | regional | `ec2.describe_vpcs`, `describe_subnets`, `describe_route_tables`, `describe_nat_gateways`, `describe_vpc_peering_connections` |
| `SecurityGroupCollector` | regional | `ec2.describe_security_groups` |
| `S3BucketCollector` | global + regional follow-up | `s3.list_buckets`, then per-bucket `get_bucket_location`, `get_bucket_encryption`, `get_public_access_block`, `get_bucket_policy` |
| `RdsCollector` | regional | `rds.describe_db_instances`, `rds.describe_db_clusters` |
| `IamCollector` | global | `iam.list_roles`, `iam.list_policies(Scope='Local')`, `iam.get_role`, `iam.list_attached_role_policies`, `iam.get_role_last_used` |
| `LambdaCollector` | regional | `lambda.list_functions`, `lambda.get_function_configuration` (selective for VPC + triggers) |
| `EcsCollector` | regional | `ecs.list_clusters`, `ecs.describe_clusters`, `ecs.list_services` |
| `EksCollector` | regional | `eks.list_clusters`, `eks.describe_cluster` |
| `CloudFormationCollector` | regional | `cloudformation.describe_stacks` |
| `ConfigCollector` | regional (best-effort) | `config.list_discovered_resources` (used for cross-validation) |
| `ResourceExplorerCollector` | regional aggregator (best-effort) | `resource-explorer-2.search` |
| `CostExplorerCollector` | global (us-east-1) | `ce.get_cost_and_usage` |
| `CrossAccountReferenceCollector` | derived | scans S3 bucket policies + IAM trust policies for foreign account principals |

Every collector must:
- Use `SessionManager.client(...)`.
- Use the boto3 paginator pattern for any List/Describe with `NextToken` or `Marker`.
- Wrap each per-resource enrichment call in `try/except ClientError` and emit a `PartialDataWarning` instead of raising.
- Never mutate input. Never call any non-Describe/List/Get API.

---

### Component 4: `Renderer` (`src/outputs/`)

**Purpose**: Single output path. Takes a typed `EnvironmentInventory`, writes JSON, and renders Markdown via a Jinja2 template.

**Interface**:
```python
from pathlib import Path
from src.outputs.schemas.inventory_schema import EnvironmentInventory

class InventoryRenderer:
    def __init__(self, template_dir: Path) -> None: ...

    def write_json(self, inventory: EnvironmentInventory, path: Path) -> Path:
        """Write inventory.model_dump_json(indent=2) to path. Returns path."""

    def write_markdown(self, inventory: EnvironmentInventory, path: Path) -> Path:
        """Render src/outputs/templates/inventory_template.md with Jinja2. Returns path."""
```

**Template** (`src/outputs/templates/inventory_template.md`):
- Title with account ID + scan timestamp
- Summary table: total resources, resources by type, regions scanned
- Per-region resource breakdown
- VPCs and CIDR list (used heavily by Module 3)
- IAM roles summary
- Cost summary (last N months)
- Cross-account references section
- **Partial Data Warnings** section if any warnings present

---

## Data Models

The schemas live in `src/outputs/schemas/inventory_schema.py`. They are the contract for Modules 2, 3, and 4.

### Severity (shared enum)

```python
from enum import Enum

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
```

### Core resource entry

```python
from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime

class ResourceEntry(BaseModel):
    """One AWS resource of any type."""
    model_config = ConfigDict(extra="forbid")

    resource_type: str            # e.g., "AWS::EC2::Instance"
    resource_id: str              # e.g., "i-0abc123def456" or ARN
    arn: str | None = None
    region: str                   # "us-east-1" or "global"
    tags: dict[str, str] = Field(default_factory=dict)
    properties: dict = Field(default_factory=dict)  # service-specific payload
```

**Validation rules**:
- `resource_type` must match the regex `^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$`.
- `region` must be either `"global"` or a valid AWS region code (`^[a-z]{2}-[a-z]+-\d$`).
- `resource_id` must be non-empty.

### VPC summary (used by Module 3)

```python
class SubnetSummary(BaseModel):
    subnet_id: str
    cidr_block: str
    availability_zone: str
    is_public: bool

class VpcSummary(BaseModel):
    vpc_id: str
    region: str
    cidr_block: str
    additional_cidr_blocks: list[str] = Field(default_factory=list)
    is_default: bool
    subnets: list[SubnetSummary] = Field(default_factory=list)
    nat_gateway_ids: list[str] = Field(default_factory=list)
    peering_connection_ids: list[str] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)
```

### IAM role summary

```python
class IamRoleSummary(BaseModel):
    role_name: str
    arn: str
    trust_policy: dict             # raw assume role policy document
    attached_managed_policies: list[str] = Field(default_factory=list)
    inline_policy_names: list[str] = Field(default_factory=list)
    last_used_at: datetime | None = None
    last_used_region: str | None = None
    tags: dict[str, str] = Field(default_factory=dict)
```

### Cost summary

```python
class MonthlyCostEntry(BaseModel):
    month: str                     # "YYYY-MM"
    service: str                   # AWS service name as returned by Cost Explorer
    amount_usd: float
    unit: str = "USD"

class CostSummary(BaseModel):
    lookback_months: int
    granularity: str = "MONTHLY"
    entries: list[MonthlyCostEntry] = Field(default_factory=list)
    total_usd: float = 0.0
```

### Cross-account reference

```python
class CrossAccountReference(BaseModel):
    source_resource_arn: str
    source_resource_type: str
    foreign_account_id: str
    relationship: str              # "s3_bucket_policy_principal" | "iam_trust_principal" | etc.
    detail: str                    # human-readable description
```

### Partial-data warning

```python
class PartialDataWarning(BaseModel):
    service: str                   # e.g., "ec2", "s3"
    region: str                    # or "global"
    resource_id: str | None = None # if the failure was scoped to one resource
    error_code: str | None = None  # boto3 error code if available
    message: str
```

### Top-level `EnvironmentInventory`

```python
class EnvironmentInventory(BaseModel):
    """Module 1 output. The contract consumed by Modules 2, 3, 4."""
    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    account_id: str                                    # the acquired account
    scan_timestamp: datetime                           # UTC, set at scan completion
    regions_scanned: list[str]
    regions_skipped: list[str] = Field(default_factory=list)

    total_resources: int
    resources_by_type: dict[str, int] = Field(default_factory=dict)
    resources: list[ResourceEntry] = Field(default_factory=list)

    vpcs: list[VpcSummary] = Field(default_factory=list)
    iam_roles: list[IamRoleSummary] = Field(default_factory=list)
    cost_summary: CostSummary | None = None
    cross_account_references: list[CrossAccountReference] = Field(default_factory=list)

    warnings: list[PartialDataWarning] = Field(default_factory=list)
    scan_duration_seconds: float
```

**Validation rules**:
- `account_id` must be a 12-digit string.
- `total_resources` must equal `len(resources)`.
- `resources_by_type[t]` must equal the count of `resources` whose `resource_type == t`.
- `regions_scanned` and `regions_skipped` must be disjoint.

---

## Key Functions with Formal Specifications

### Function 1: `SessionManager.assume`

```python
def assume(self, role_arn: str, external_id: str, session_name: str = "AcquireKitDiscovery") -> None
```

**Preconditions**:
- `role_arn` matches `^arn:aws:iam::\d{12}:role/.+$`.
- `external_id` is a non-empty string.
- The execution environment has IAM permissions to call `sts:AssumeRole` against `role_arn`.

**Postconditions**:
- `self.account_id` equals the 12-digit account ID extracted from `role_arn`.
- `self.expires_at` is in the future and not more than 3600 seconds away.
- Subsequent calls to `self.client(...)` return clients signed with the assumed credentials.
- If called again before expiry, the existing session is reused (idempotent).
- If called again after expiry, a fresh AssumeRole occurs.

**Failure modes (raise)**:
- `STSAssumeRoleError` (custom) wrapping `botocore.exceptions.ClientError` with codes `AccessDenied`, `InvalidParameterValue`, or `RegionDisabledException`.

**Loop invariants**: N/A (no loops).

---

### Function 2: `SessionManager.client`

```python
def client(self, service: str, region: str | None = None) -> Any
```

**Preconditions**:
- `assume(...)` has been called at least once.
- `service` is a valid boto3 service name.
- `region` is either `None` (for global services) or a valid region code.

**Postconditions**:
- Returns a configured `boto3.client` instance using the current temporary credentials.
- If credentials are within 5 minutes of expiry, a fresh `sts:AssumeRole` is performed before the client is built.
- The returned client has retry config `mode="standard", max_attempts=5`.

**Failure modes**:
- `RuntimeError("session not assumed")` if `assume(...)` was never called.
- Re-raises `STSAssumeRoleError` if refresh fails.

**Loop invariants**: N/A.

---

### Function 3: `DiscoveryScanner.run`

```python
def run(self, request: DiscoveryRequest) -> DiscoveryResult
```

**Preconditions**:
- `request` is a valid `DiscoveryRequest` (Pydantic-validated).
- `self.session` is constructed but not necessarily assumed.

**Postconditions**:
- `result.inventory` is a fully populated `EnvironmentInventory` whose `account_id` equals `request.target_account_id`.
- Files exist at `result.json_path` and `result.markdown_path`.
- `result.inventory.warnings` contains a `PartialDataWarning` for every collector failure.
- `result.duration_seconds` is the wall-clock time of the scan.
- No mutating AWS API was ever invoked (enforced by the read-only role + collector contracts).
- The function returns even if every collector except STS fails — degenerate inventories are valid output.

**Failure modes (raise)**:
- `STSAssumeRoleError` if the cross-account role cannot be assumed.
- `RegionEnumerationError` if neither `account.list_regions` nor `ec2.describe_regions` succeed.
- `OutputWriteError` if the JSON or Markdown file cannot be written to `request.output_dir`.

**Loop invariants** (region loop):
- After processing region *r*: `inventory.resources_by_type` reflects all resources gathered from regions processed so far.
- `inventory.warnings` contains warnings for all failures encountered up to and including region *r*.
- `len(inventory.regions_scanned) + len(inventory.regions_skipped)` equals the number of regions processed so far.

---

### Function 4: `RegionalCollector.collect` (contract for every regional collector)

```python
def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]
```

**Preconditions**:
- `region` is a valid region code where the assumed role has at least `ViewOnlyAccess` permissions.
- `SessionManager` has live credentials.

**Postconditions**:
- Returns `(resources, warnings)`.
- Every `ResourceEntry` in `resources` has `region == region` (or `"global"` for global collectors).
- Every API failure produces exactly one `PartialDataWarning`; no exceptions propagate.
- The function never invokes any non-`Describe*`, non-`Get*`, or non-`List*` API.

**Failure modes**: None propagated. All caught and converted to warnings.

**Loop invariants** (paginator loop):
- Before iteration *i*: all entries from pages `[0..i-1]` have been appended to `resources`.
- No page is processed twice.

---

### Function 5: `_normalize_to_resource_entry` (helper)

```python
def _normalize_to_resource_entry(
    resource_type: str,
    raw: dict,
    region: str,
    id_field: str,
    arn_field: str | None = None,
) -> ResourceEntry
```

**Preconditions**:
- `raw[id_field]` exists and is a non-empty string.
- `resource_type` is well-formed (`AWS::Service::Type`).

**Postconditions**:
- Returns a `ResourceEntry` whose `tags` are flattened from the AWS `[{Key,Value}]` shape into a dict.
- `properties` contains the original `raw` minus the tag list and the id/arn fields (which are promoted to top-level).
- No exception unless a precondition is violated.

---

## Algorithmic Pseudocode

### Main Discovery Algorithm

```python
ALGORITHM run(request)
INPUT:  request: DiscoveryRequest
OUTPUT: result: DiscoveryResult

BEGIN
  ASSERT request.target_account_id matches r"^\d{12}$"
  ASSERT request.role_arn endswith request.target_account_id IN role path
  ASSERT request.external_id is non-empty

  start_time ← now_utc()
  inventory ← EnvironmentInventory(
      account_id = request.target_account_id,
      scan_timestamp = start_time,
      regions_scanned = [],
      total_resources = 0,
  )

  // 1. Establish cross-account session (FATAL on failure)
  TRY
    session_manager.assume(request.role_arn, request.external_id)
  EXCEPT STSAssumeRoleError AS e
    RAISE e   // The only fatal path other than region enumeration

  // 2. Enumerate enabled regions (FATAL only if both methods fail)
  regions ← request.regions OR list_enabled_regions()

  // 3. Per-region scan — defensive, never aborts
  FOR each region IN regions DO
    ASSERT inventory invariant holds
    TRY
      IF session_manager.is_expired() THEN
        session_manager.assume(request.role_arn, request.external_id)
      END IF

      regional_collectors ← [
          Ec2InstanceCollector, VpcCollector, SecurityGroupCollector,
          RdsCollector, LambdaCollector, EcsCollector, EksCollector,
          CloudFormationCollector, ConfigCollector,
      ]

      region_resources ← []
      region_warnings  ← []
      FOR each collector IN regional_collectors DO
        (entries, warnings) ← collector.collect(region)
        region_resources.extend(entries)
        region_warnings.extend(warnings)
      END FOR

      // VPCs get extracted into the typed `vpcs` list as well
      inventory.vpcs.extend(extract_vpc_summaries(region_resources, region))

      inventory.resources.extend(region_resources)
      inventory.warnings.extend(region_warnings)
      inventory.regions_scanned.append(region)
    EXCEPT Exception AS e
      // Region-level failure (e.g., region disabled mid-scan)
      inventory.warnings.append(PartialDataWarning(
          service="*", region=region, message=str(e)))
      inventory.regions_skipped.append(region)
    END TRY
  END FOR

  // 4. Global collectors — run once
  FOR each global_collector IN [
      IamCollector, S3BucketCollector,
      CostExplorerCollector (IF request.include_cost_data),
      CrossAccountReferenceCollector
  ] DO
    TRY
      (entries, warnings) ← global_collector.collect()
      inventory.resources.extend(entries)
      inventory.warnings.extend(warnings)
      apply_typed_extractions(inventory, entries)  // iam_roles, cost_summary, refs
    EXCEPT Exception AS e
      inventory.warnings.append(PartialDataWarning(
          service=global_collector.service_name, region="global", message=str(e)))
    END TRY
  END FOR

  // 5. Finalize aggregates
  inventory.total_resources       ← length(inventory.resources)
  inventory.resources_by_type     ← group_count(inventory.resources, key="resource_type")
  inventory.scan_duration_seconds ← (now_utc() - start_time).total_seconds()

  ASSERT inventory.total_resources == length(inventory.resources)
  ASSERT sum(inventory.resources_by_type.values()) == inventory.total_resources

  // 6. Render outputs (FATAL on write failure — caller needs to know)
  json_path ← renderer.write_json(inventory, request.output_dir / "inventory.json")
  md_path   ← renderer.write_markdown(inventory, request.output_dir / "inventory.md")

  RETURN DiscoveryResult(
      inventory=inventory,
      json_path=json_path,
      markdown_path=md_path,
      duration_seconds=inventory.scan_duration_seconds,
      warnings=[w.message FOR w IN inventory.warnings],
  )
END
```

**Preconditions**:
- `request` is Pydantic-validated.
- `session_manager` and `renderer` are constructed.

**Postconditions**:
- Returns a complete `DiscoveryResult` or raises one of the three fatal errors.
- Every per-resource error is captured as a `PartialDataWarning` and never propagates.

**Loop invariants**:
- *Region loop*: after iteration *i*, `regions_scanned ∪ regions_skipped` equals the first *i+1* regions, and `total_resources` equals `len(resources)` accumulated from those regions plus any global resources gathered so far (zero at this stage).
- *Global-collector loop*: after iteration *j*, the first *j+1* global collectors have either contributed resources or contributed exactly one warning.

---

### Defensive Collector Algorithm (template every collector follows)

```python
ALGORITHM collect_paginated(service, region, list_op, normalize_fn, resource_type)
INPUT:  service        : str         // e.g., "ec2"
        region         : str         // or "global"
        list_op        : str         // e.g., "describe_instances"
        normalize_fn   : function    // raw dict → ResourceEntry
        resource_type  : str         // e.g., "AWS::EC2::Instance"
OUTPUT: (resources, warnings)

BEGIN
  resources ← []
  warnings  ← []

  TRY
    client    ← session_manager.client(service, region)
    paginator ← client.get_paginator(list_op)
  EXCEPT NotImplementedError, OperationNotPageableError
    paginator ← single_call_iterator(client, list_op)
  EXCEPT ClientError AS e
    warnings.append(PartialDataWarning(
        service=service, region=region, error_code=e.response.Error.Code, message=e))
    RETURN (resources, warnings)
  END TRY

  FOR each page IN paginator DO
    ASSERT all previously processed pages are in `resources`
    FOR each raw IN page.items DO
      TRY
        resources.append(normalize_fn(raw, region, resource_type))
      EXCEPT Exception AS e
        warnings.append(PartialDataWarning(
            service=service, region=region,
            resource_id=raw.get("Id") or raw.get("Arn"),
            message=str(e)))
        // continue to next item — never abort the page
      END TRY
    END FOR
  END FOR

  RETURN (resources, warnings)
END
```

**Loop invariants**:
- After processing page *p*: `resources` contains every successfully normalized item from pages `0..p`, and `warnings` contains exactly one entry per item that failed normalization in those pages.

---

### S3-specific algorithm (illustrates the "global list, per-bucket regional follow-up" pattern)

```python
ALGORITHM collect_s3_buckets()
INPUT:  none
OUTPUT: (resources, warnings)

BEGIN
  resources ← []
  warnings  ← []

  TRY
    s3_global ← session_manager.client("s3", region="us-east-1")
    buckets   ← s3_global.list_buckets().Buckets
  EXCEPT ClientError AS e
    warnings.append(PartialDataWarning(service="s3", region="global", message=e))
    RETURN (resources, warnings)
  END TRY

  FOR each bucket IN buckets DO
    region ← "unknown"
    properties ← {creation_date: bucket.CreationDate}

    TRY
      loc ← s3_global.get_bucket_location(Bucket=bucket.Name).LocationConstraint
      region ← normalize_s3_location(loc)  // None|"" → "us-east-1"
    EXCEPT ClientError AS e
      warnings.append(PartialDataWarning(
          service="s3", region="global", resource_id=bucket.Name,
          error_code=e.response.Error.Code, message="get_bucket_location"))
    END TRY

    s3_regional ← session_manager.client("s3", region=region) IF region != "unknown"
                  ELSE s3_global

    // Each enrichment call is independent — failures are scoped warnings
    properties.encryption       ← safe_call(s3_regional.get_bucket_encryption, Bucket=bucket.Name) DEFAULT None
    properties.public_access    ← safe_call(s3_regional.get_public_access_block, Bucket=bucket.Name) DEFAULT None
    properties.policy           ← safe_call(s3_regional.get_bucket_policy, Bucket=bucket.Name) DEFAULT None

    resources.append(ResourceEntry(
        resource_type="AWS::S3::Bucket",
        resource_id=bucket.Name,
        arn=f"arn:aws:s3:::{bucket.Name}",
        region=region,
        tags=safe_call(s3_regional.get_bucket_tagging, Bucket=bucket.Name) DEFAULT {},
        properties=properties,
    ))
  END FOR

  RETURN (resources, warnings)
END
```

Where `safe_call(fn, **kwargs)` wraps a single AWS call in `try/except ClientError` and returns the default when any error (including `NoSuchBucketPolicy`, `ServerSideEncryptionConfigurationNotFoundError`, etc.) is raised, appending a warning to the outer scope.

---

## Example Usage

### As a CLI

```python
# src/agent/tools/discovery.py — __main__ entry point
import argparse
from pathlib import Path
from src.agent.session import SessionManager
from src.agent.tools.discovery import DiscoveryScanner, DiscoveryRequest
from src.outputs import InventoryRenderer

def cli_main() -> int:
    parser = argparse.ArgumentParser(prog="python -m src.agent.tools.discovery")
    parser.add_argument("--target-account", required=True)
    parser.add_argument("--role-arn", required=True)
    parser.add_argument("--external-id", required=True)
    parser.add_argument("--regions", nargs="*", default=None)
    parser.add_argument("--output-dir", default="./outputs")
    parser.add_argument("--no-cost", action="store_true")
    args = parser.parse_args()

    request = DiscoveryRequest(
        target_account_id=args.target_account,
        role_arn=args.role_arn,
        external_id=args.external_id,
        regions=args.regions,
        output_dir=args.output_dir,
        include_cost_data=not args.no_cost,
    )
    scanner = DiscoveryScanner(session=SessionManager())
    result = scanner.run(request)

    print(f"Inventory written to: {result.json_path}")
    print(f"Markdown report:      {result.markdown_path}")
    print(f"Resources discovered: {result.inventory.total_resources}")
    print(f"Warnings:             {len(result.inventory.warnings)}")
    return 0

if __name__ == "__main__":
    raise SystemExit(cli_main())
```

### As a Bedrock AgentCore action group (Lambda)

```python
# src/agent/tools/discovery.py — Lambda handler
import json
from src.agent.session import SessionManager
from src.agent.tools.discovery import DiscoveryScanner, DiscoveryRequest

def lambda_handler(event: dict, context) -> dict:
    """AgentCore action group invocation.

    Expected event shape (AgentCore Lambda action group):
        {
          "actionGroup": "DiscoveryTools",
          "function": "run_discovery",
          "parameters": [
            {"name": "target_account_id", "value": "987654321098"},
            {"name": "role_arn",           "value": "arn:aws:iam::...:role/AcquireKitReadOnlyRole"},
            {"name": "external_id",        "value": "..."},
            ...
          ]
        }
    """
    params = {p["name"]: p["value"] for p in event.get("parameters", [])}
    request = DiscoveryRequest(
        target_account_id=params["target_account_id"],
        role_arn=params["role_arn"],
        external_id=params["external_id"],
        regions=params.get("regions"),
        output_dir=params.get("output_dir", "/tmp/outputs"),
    )
    scanner = DiscoveryScanner(session=SessionManager())
    result = scanner.run(request)

    # AgentCore expects a structured response that the LLM can read
    return {
        "response": {
            "actionGroup": event["actionGroup"],
            "function": event["function"],
            "functionResponse": {
                "responseBody": {
                    "application/json": {
                        "body": json.dumps({
                            "account_id": result.inventory.account_id,
                            "total_resources": result.inventory.total_resources,
                            "regions_scanned": result.inventory.regions_scanned,
                            "warning_count": len(result.inventory.warnings),
                            "json_path": result.json_path,
                            "markdown_path": result.markdown_path,
                        })
                    }
                }
            }
        }
    }
```

---

## Correctness Properties

These are the properties Module 1 must uphold. Each maps directly to a property-based test in `tests/unit/test_discovery.py`.

### Property 1: Read-only invariant

**Validates: Requirements 6.1, 6.2, 6.3, 6.4**

For any `DiscoveryRequest` and any AWS API call made during `run(...)`, the API verb is one of `Describe*`, `Get*`, `List*`, `Search`, `Lookup*`, or `AssumeRole`. No mutating verb is ever invoked.

```python
# Verified by patching boto3 and asserting on every captured call name.
assert all(api in READ_ONLY_VERBS for api in calls_observed_during_scan)
```

### Property 2: Aggregate consistency

**Validates: Requirements 7.4**

After `run(...)` returns, the inventory's count fields agree with its `resources` list.

```python
assert inventory.total_resources == len(inventory.resources)
assert sum(inventory.resources_by_type.values()) == inventory.total_resources
# ∀t, resources_by_type[t] == |{r ∈ resources : r.resource_type == t}|
for t, n in inventory.resources_by_type.items():
    assert n == sum(1 for r in inventory.resources if r.resource_type == t)
```

### Property 3: Region partition

**Validates: Requirements 2.5, 2.6**

`regions_scanned` and `regions_skipped` are disjoint, and their union covers every region processed during the scan.

```python
assert set(inventory.regions_scanned).isdisjoint(set(inventory.regions_skipped))
```

### Property 4: Defensive scan completion

**Validates: Requirements 5.1, 5.5, 5.6, 5.7, 5.8**

For any failure injected into a single collector, `run(...)` still returns a valid `EnvironmentInventory` and surfaces a `PartialDataWarning` for the failed service. The scan never aborts on a per-resource failure.

```python
assert isinstance(result.inventory, EnvironmentInventory)
assert any(w.service == failed_service for w in result.inventory.warnings)
```

### Property 5: ExternalId enforcement

**Validates: Requirements 1.7, 1.8**

If `external_id` is empty or omitted, `AssumeRole` is never called and `run(...)` raises a Pydantic validation error before any AWS call is made.

```python
with pytest.raises(ValidationError):
    DiscoveryRequest(target_account_id="123456789012", role_arn="...", external_id="")
```

### Property 6: Schema round-trip

**Validates: Requirements 7.7, 7.8**

JSON serialization of the inventory parses back to an equal model.

```python
serialized = inventory.model_dump_json()
restored   = EnvironmentInventory.model_validate_json(serialized)
assert restored == inventory
```

### Property 7: Account-id consistency

**Validates: Requirements 10.1, 10.2, 10.3, 10.4, 10.5**

`inventory.account_id` always equals the account ID embedded in `role_arn` and the account ID reported by `sts:GetCallerIdentity` after assumption.

```python
assert inventory.account_id == account_id_from_arn(request.role_arn)
```

### Property 8: No secret leakage

**Validates: Requirements 1.9, 11.1, 11.2, 11.3, 11.4, 11.5**

The serialized inventory never contains AWS credential field names or values. Logs at INFO level never include the session token.

```python
dumped = inventory.model_dump_json()
assert "aws_session_token" not in dumped
assert "aws_secret_access_key" not in dumped
```

### Property 9: Multi-region completeness

**Validates: Requirements 2.1, 2.4, 2.5**

Every region requested (or every enabled region, when none was specified) appears in either `regions_scanned` or `regions_skipped` once the scan completes.

```python
for r in requested_regions:
    assert r in inventory.regions_scanned or r in inventory.regions_skipped
```

---

## Error Handling

### Error Scenario 1: Cross-account AssumeRole denied

**Condition**: `sts:AssumeRole` returns `AccessDenied`, `InvalidParameterValue`, or the role's trust policy rejects the parent account / ExternalId.

**Response**: Raise `STSAssumeRoleError` with a clear message including the role ARN (but **never** the ExternalId value). This is one of the few fatal errors — a scan cannot proceed without a session.

**Recovery**: Caller surfaces the error. Customer operator verifies that the customer-deployed CloudFormation stack used the correct ParentAccountId and ExternalId.

---

### Error Scenario 2: Per-resource permission denied

**Condition**: A specific Describe/Get/List call returns `AccessDenied` or `UnauthorizedOperation` (e.g., the customer's role lacks `eks:ListClusters`).

**Response**: Catch the `ClientError`, log at WARN level with structured fields `{service, region, error_code}`, append a `PartialDataWarning`, continue to the next collector or page.

**Recovery**: The inventory is published with the warning. Module 2/3/4 can still operate on partial data. The Markdown report has a "Partial Data Warnings" section that flags it for the operator to escalate to the customer.

---

### Error Scenario 3: Throttling / rate limiting

**Condition**: `ThrottlingException`, `RequestLimitExceeded`, `TooManyRequestsException` from any AWS service.

**Response**: Handled by boto3's standard retry mode (`retries={"mode": "standard", "max_attempts": 5}`) with exponential backoff and jitter. If retries are exhausted, the failure is converted to a `PartialDataWarning` like any other error.

**Recovery**: The scan continues. For very large accounts, the scanner is single-threaded by design in MVP to keep the API call rate predictable.

---

### Error Scenario 4: Service unavailable in region

**Condition**: A service is not available in a given region (e.g., older or opt-in regions). The boto3 call raises `EndpointConnectionError` or returns `OptInRequired`.

**Response**: Catch as `PartialDataWarning(service=..., region=..., message="service not available in region")`. Continue.

**Recovery**: No customer action required. Documented as expected.

---

### Error Scenario 5: STS session expiry mid-scan

**Condition**: The 1-hour session token expires while a long-running collector is still iterating.

**Response**: Detected one of two ways:
1. Proactively via `SessionManager.is_expired(skew_seconds=300)` — the scanner re-assumes between regions.
2. Reactively via `ClientError` with code `ExpiredToken` — the collector triggers `SessionManager.assume(...)` and retries the failed call once.

**Recovery**: Transparent to the caller. The retry costs at most one additional STS call.

---

### Error Scenario 6: Region enumeration failure

**Condition**: Both `account.list_regions` and `ec2.describe_regions(AllRegions=False)` fail.

**Response**: Raise `RegionEnumerationError`. Fatal — without a region list, the multi-region scan cannot proceed.

**Recovery**: Caller can re-run with an explicit `--regions` argument as a workaround.

---

### Error Scenario 7: Output write failure

**Condition**: `request.output_dir` is read-only or the disk is full.

**Response**: Raise `OutputWriteError` after the scan has completed in-memory. The caller still has access to the `EnvironmentInventory` Pydantic object via the exception payload.

**Recovery**: Retry to a different directory.

---

## Testing Strategy

### Unit Testing Approach

- **Tooling**: `pytest >= 7.0` with `moto >= 5.0` to mock AWS APIs.
- **Test file**: `tests/unit/test_discovery.py`.
- **Scope per test**: One collector at a time, plus integration tests for `DiscoveryScanner.run`.
- **Coverage targets**:
  - Every collector class has at least one happy-path test and one defensive-failure test.
  - `DiscoveryScanner.run` is tested end-to-end against a moto-mocked multi-region environment with the PropTech-shaped fixture (2 VPCs, 15 EC2, 3 RDS, 20 IAM roles, 10 S3 buckets).
  - Empty-account test (zero resources in zero regions).
  - All-deny test: a role that can AssumeRole but has zero read permissions — must produce an inventory with all-warnings and zero resources, **not** raise.

### Property-Based Testing Approach

- **Tooling**: `hypothesis >= 6.0` (already in `requirements.txt`).
- **Properties to test** (mapping to the Correctness Properties section):
  - Aggregate consistency: for any randomly generated list of `ResourceEntry` objects, building an `EnvironmentInventory` and asserting `total_resources == len(resources)` and the `resources_by_type` invariant.
  - Schema round-trip: `EnvironmentInventory.model_validate_json(inventory.model_dump_json()) == inventory`.
  - Region partition: random injections of region failures never produce overlap between `regions_scanned` and `regions_skipped`.
  - Read-only invariant: a moto patch that asserts on every non-read API call ensures no mutation is ever attempted regardless of input.

### Integration Testing Approach

- **Sandbox account**: a dedicated AWS sandbox account with the `AcquireKitReadOnlyRole` deployed via the customer CloudFormation template.
- **Scenarios**:
  - Full multi-region scan against the sandbox account; assert known resources are found.
  - Restricted-permissions scan: deploy a stripped role missing `eks:*`; assert the scan completes with EKS warnings.
  - ExternalId mismatch: attempt with wrong ExternalId; assert `STSAssumeRoleError`.

### Fixtures

- `tests/fixtures/sample_account_data.json` — moto-loadable definition of a PropTech-shaped account.
- `tests/fixtures/expected_inventory.json` — the exact `EnvironmentInventory` JSON expected from running discovery against the fixture.
- Unit tests load both, run the scanner against the moto-populated account, and assert deep equality on the resulting inventory (with `scan_timestamp` and `scan_duration_seconds` masked).

---

## Performance Considerations

- **Single-threaded by default**. Phase 1 prioritizes correctness and predictable API call rates over speed. A typical PropTech-sized account (a few hundred resources across 4–6 regions) completes in 60–180 seconds.
- **Pagination everywhere**. Every List/Describe call uses the boto3 paginator pattern to handle accounts with thousands of resources without buffering all results into memory at once.
- **Lazy enrichment**. Per-bucket or per-role enrichment calls (e.g., `get_bucket_policy`, `get_role_last_used`) are batched per resource and skipped when listing alone is sufficient for the schema.
- **Forward hook for parallelism (Phase 2)**. The `DiscoveryScanner` is structured so that the per-region loop can be moved to `concurrent.futures.ThreadPoolExecutor(max_workers=8)` without changing collector contracts. Cost Explorer remains serialized to avoid `ce.GetCostAndUsage` quota issues.
- **Cost Explorer call budget**. Limited to a single `get_cost_and_usage` call with `Granularity=MONTHLY` and `TimePeriod` covering `cost_lookback_months`. Cost Explorer charges $0.01 per paginated request — the design uses one call, not per-service.
- **Lambda timeout sizing**. When invoked as an action group, the Lambda is configured for **15 minutes** (the AWS Lambda max) and **1 GB memory**. For accounts that exceed 15 minutes, the design reserves the option to switch to Step Functions orchestration in Phase 2 — out of scope for MVP.

---

## Security Considerations

- **Read-only is enforced at three layers**:
  1. The customer-deployed `AcquireKitReadOnlyRole` uses `SecurityAudit` + `ViewOnlyAccess` managed policies plus an explicit `Deny` on mutating actions.
  2. The collector contracts in this design forbid any non-Describe/Get/List API call.
  3. The agent system prompt instructs Claude never to suggest mutations.
- **ExternalId** is passed via the request and enforced by the role's trust policy. It is **never** logged. The `SessionManager` accepts it as a function argument and passes it to STS without storing it on the instance.
- **Credential handling**: `aws_session_token` and `aws_secret_access_key` are held in memory only, never written to disk, never serialized into the inventory JSON. Property 8 in the Correctness Properties section is a regression test for this.
- **Data residency**: All API calls are read-only against the customer's account. The only data leaving the account is the `EnvironmentInventory` JSON + Markdown — written initially to `/tmp` (Lambda) or `./outputs` (CLI). Storage of these artifacts is the operator's responsibility (see CDK stack for S3 destination).
- **Audit trail**: Every API call is logged in CloudTrail in both accounts (parent: AssumeRole; acquired: every Describe/Get/List).
- **Logging hygiene**: The structured logger uses INFO for resource counts, WARN for `PartialDataWarning`, ERROR for fatal aborts. Tags and properties of customer resources are logged at DEBUG only and disabled in production.

---

## Dependencies

### Internal (within AcquireKit)

| Dependency | Reason |
|------------|--------|
| `src.outputs.schemas.inventory_schema` | The Pydantic models defined here are the module's output contract. |
| `src.agent.session` | The `SessionManager` interface defined in this design — Module 1 implements it as the first consumer. |
| `src.outputs.templates.inventory_template.md` (Jinja2) | Markdown rendering. |

### External (Python packages, already in `requirements.txt`)

| Package | Version | Use |
|---------|---------|-----|
| `boto3` | `>=1.34.0` | All AWS API calls |
| `botocore` | `>=1.34.0` | Retry config, exception types |
| `pydantic` | `>=2.0` | `EnvironmentInventory` and all sub-models |
| `jinja2` | `>=3.1` | Markdown rendering |
| `rich` | `>=13.0` | CLI output formatting |
| `pytest` | `>=7.0` | Unit and integration tests |
| `moto` | `>=5.0` | AWS mocking in tests |
| `hypothesis` | `>=6.0` | Property-based tests |

### AWS dependencies (read-only)

| Service | Required APIs |
|---------|---------------|
| STS | `AssumeRole` (with ExternalId, Duration=3600) |
| Account | `ListRegions` |
| EC2 | `DescribeRegions`, `DescribeInstances`, `DescribeVpcs`, `DescribeSubnets`, `DescribeRouteTables`, `DescribeNatGateways`, `DescribeVpcPeeringConnections`, `DescribeSecurityGroups` |
| S3 | `ListBuckets`, `GetBucketLocation`, `GetBucketEncryption`, `GetPublicAccessBlock`, `GetBucketPolicy`, `GetBucketTagging` |
| RDS | `DescribeDBInstances`, `DescribeDBClusters` |
| IAM | `ListRoles`, `ListPolicies`, `GetRole`, `ListAttachedRolePolicies`, `ListRolePolicies`, `GetRoleLastUsed` |
| Lambda | `ListFunctions`, `GetFunctionConfiguration` |
| ECS | `ListClusters`, `DescribeClusters`, `ListServices` |
| EKS | `ListClusters`, `DescribeCluster` |
| CloudFormation | `DescribeStacks` |
| Config | `ListDiscoveredResources` |
| Resource Explorer | `Search`, `ListIndexes` |
| Cost Explorer | `GetCostAndUsage` |

All of these are covered by the `SecurityAudit` + `ViewOnlyAccess` managed policies plus the additional inline read-only statements defined in `src/iam/acquired_role.json`.
