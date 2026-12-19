# Design Document: Extended Discovery Collectors

## Overview

This design extends AcquireKit's Module 1 Discovery with 14 optional "extended" resource collectors that inventory additional AWS services beyond the core 13. Extended collectors are opt-in via a `scan_profile` parameter (`"core"` or `"full"`) and follow the same defensive, read-only patterns established for core collectors.

The key design goals are:

1. **Zero regression** — existing consumers, tests, and CLI/Lambda interfaces work unchanged when `scan_profile` is omitted or set to `"core"`.
2. **Incremental delivery** — each extended collector can be added independently without modifying the scanner orchestration.
3. **Source tagging** — every `ResourceEntry` carries a `properties["_source"]` tag (`"core"` or `"extended"`) so Module 4 can distinguish extended resources from baseline-comparable core resources.
4. **Same defensive guarantees** — extended collectors never raise, never mutate, and emit `PartialDataWarning` on any per-resource failure.

The 14 new services covered: DynamoDB, ElastiCache, Route 53, CloudFront, ELBv2 (ALB/NLB), EBS (standalone volumes), EFS, SQS, SNS, Secrets Manager, KMS, ECR, Redshift, and OpenSearch.

---

## Architecture

```mermaid
graph TD
    subgraph Scanner["DiscoveryScanner.run()"]
        direction TB
        REQ[DiscoveryRequest<br/>scan_profile: core|full]
        
        subgraph CoreLoop["Core Collector Loop (always runs)"]
            CC1[Ec2InstanceCollector]
            CC2[VpcCollector]
            CC3[SecurityGroupCollector]
            CC4[RdsCollector]
            CC5[LambdaCollector]
            CC6[EcsCollector]
            CC7[EksCollector]
            CC8[CloudFormationCollector]
            CC9[ConfigCollector]
            CC10[ResourceExplorerCollector]
        end
        
        subgraph ExtLoop["Extended Collector Loop (scan_profile=full only)"]
            EC1[DynamoDbCollector]
            EC2[ElastiCacheCollector]
            EC3[ElbCollector]
            EC4[EbsCollector]
            EC5[EfsCollector]
            EC6[SqsCollector]
            EC7[SnsCollector]
            EC8[SecretsManagerCollector]
            EC9[KmsCollector]
            EC10[EcrCollector]
            EC11[RedshiftCollector]
            EC12[OpenSearchCollector]
        end
        
        subgraph GlobalExt["Extended Global Collectors (scan_profile=full only)"]
            EG1[Route53Collector]
            EG2[CloudFrontCollector]
        end
        
        REQ -->|always| CoreLoop
        REQ -->|if full| ExtLoop
        REQ -->|if full| GlobalExt
    end
    
    subgraph Registry["Collector Registry"]
        CORE_REG["CORE_REGIONAL_COLLECTORS<br/>(tuple, 10 classes)"]
        EXT_REG["EXTENDED_REGIONAL_COLLECTORS<br/>(tuple, 12 classes)"]
        EXT_GLOBAL["EXTENDED_GLOBAL_COLLECTORS<br/>(tuple, 2 classes)"]
    end
    
    CoreLoop --> AGG[Aggregate → EnvironmentInventory]
    ExtLoop --> AGG
    GlobalExt --> AGG
    AGG --> OUT[Renderer: JSON + Markdown]
```

### Orchestration Sequence

```mermaid
sequenceDiagram
    participant Caller as CLI / Lambda
    participant Scan as DiscoveryScanner
    participant Core as Core Collectors
    participant Ext as Extended Collectors
    participant API as Acquired Account APIs
    
    Caller->>Scan: run(request{scan_profile="full"})
    Scan->>Scan: assume role, enumerate regions
    
    loop for each region
        Scan->>Core: collect_region (10 core collectors)
        Core->>API: Describe*/List* calls
        API-->>Core: resources + warnings
        Core-->>Scan: ResourceEntry[] (_source="core")
        
        Note over Scan: if scan_profile == "full"
        Scan->>Ext: collect_region (12 extended regional)
        Ext->>API: Describe*/List* calls
        API-->>Ext: resources + warnings
        Ext-->>Scan: ResourceEntry[] (_source="extended")
    end
    
    Scan->>Core: global collectors (IAM, S3, CE, xacc)
    Core-->>Scan: global resources (_source="core")
    
    Note over Scan: if scan_profile == "full"
    Scan->>Ext: global extended (Route53, CloudFront)
    Ext-->>Scan: global resources (_source="extended")
    
    Scan->>Scan: finalize EnvironmentInventory
    Scan-->>Caller: DiscoveryResult
```

---

## Components and Interfaces

### Component 1: Extended Collector Registry

**Purpose**: A simple, statically-defined tuple of collector classes that the scanner iterates when `scan_profile == "full"`. No dynamic plugin loading — just append a new class to the tuple.

**Interface** (module-level constants in `acquirekit/agent/tools/discovery.py`):

```python
# Existing core collectors (unchanged)
CORE_REGIONAL_COLLECTORS: tuple[type, ...] = (
    Ec2InstanceCollector,
    VpcCollector,
    SecurityGroupCollector,
    RdsCollector,
    LambdaCollector,
    EcsCollector,
    EksCollector,
    CloudFormationCollector,
    ConfigCollector,
    ResourceExplorerCollector,
)

# New: extended regional collectors
EXTENDED_REGIONAL_COLLECTORS: tuple[type, ...] = (
    DynamoDbCollector,
    ElastiCacheCollector,
    ElbCollector,
    EbsCollector,
    EfsCollector,
    SqsCollector,
    SnsCollector,
    SecretsManagerCollector,
    KmsCollector,
    EcrCollector,
    RedshiftCollector,
    OpenSearchCollector,
)

# New: extended global collectors
EXTENDED_GLOBAL_COLLECTORS: tuple[type, ...] = (
    Route53Collector,
    CloudFrontCollector,
)
```

**Design rationale**: A tuple is immutable and order-deterministic — tests pass regardless of import order. Adding a new collector requires only appending one class to the tuple. The scanner loop iterates the tuple unchanged.

---

### Component 2: Extended `DiscoveryRequest`

**Purpose**: Add `scan_profile` to the scanner input model so the operator controls which collectors run.

**Change** (one field addition to the existing `DiscoveryRequest` class):

```python
from typing import Literal

class DiscoveryRequest(BaseModel):
    # ... all existing fields unchanged ...
    
    scan_profile: Literal["core", "full"] = Field(
        default="core",
        description=(
            "Controls collector scope. 'core' runs the original 13 collectors; "
            "'full' adds 14 extended service collectors."
        ),
    )
```

**Backward compatibility**: The field has a default of `"core"`. Existing callers (tests, Lambda, CLI) that do not pass `scan_profile` get the original behaviour. The `Literal` type annotation causes Pydantic to raise `ValidationError` for any value other than `"core"` or `"full"` (Requirement 1.6).

---

### Component 3: Extended `EnvironmentInventory`

**Purpose**: Record which scan profile produced the inventory so downstream consumers can check it.

**Change** (one field addition to the existing `EnvironmentInventory` class):

```python
class EnvironmentInventory(BaseModel):
    # ... all existing fields unchanged ...
    
    scan_profile: str = Field(
        default="core",
        description=(
            "Which scan profile produced this inventory: 'core' or 'full'. "
            "Defaults to 'core' for backward compatibility with existing JSON."
        ),
    )
```

**Backward compatibility**: Uses `str` (not `Literal`) with a default so that:
- Existing `inventory.json` files (without `scan_profile`) parse successfully with the default `"core"`.
- `extra="forbid"` still works because `scan_profile` is a declared field with a default — Pydantic won't reject it as "extra".
- `total_resources` and `resources_by_type` count both core and extended resources (Requirement 2.5, 2.6).

---

### Component 4: Scanner Orchestration Change

**Purpose**: After core collectors complete for each region, run extended collectors if `request.scan_profile == "full"`.

**Pseudocode** (inserted into `DiscoveryScanner.run` after core regional loop):

```python
# Inside the per-region loop, after core collectors:
if request.scan_profile == "full":
    for ExtCollectorClass in EXTENDED_REGIONAL_COLLECTORS:
        collector = ExtCollectorClass(self._session)
        try:
            ext_resources, ext_warnings = self._call_with_refresh_retry(
                lambda c=collector, r=region: c.collect(r)
            )
            resources.extend(ext_resources)
            warnings.extend(ext_warnings)
        except Exception as exc:  # Property 4 catch-all
            warnings.append(
                PartialDataWarning(
                    service=collector.service_name,
                    region=region,
                    error_code=exc.__class__.__name__,
                    message=f"Extended collector {collector.service_name} failed: {exc}",
                )
            )

# After global collectors, before finalization:
if request.scan_profile == "full":
    for ExtGlobalClass in EXTENDED_GLOBAL_COLLECTORS:
        collector = ExtGlobalClass(self._session)
        try:
            ext_resources, ext_warnings = self._call_with_refresh_retry(
                collector.collect
            )
            resources.extend(ext_resources)
            warnings.extend(ext_warnings)
        except Exception as exc:  # Property 4 catch-all
            warnings.append(
                PartialDataWarning(
                    service=collector.service_name,
                    region="global",
                    error_code=exc.__class__.__name__,
                    message=f"Extended global collector {collector.service_name} failed: {exc}",
                )
            )
```

The `EnvironmentInventory` construction is updated to include `scan_profile=request.scan_profile`.

---

### Component 5: Source Tagging

**Purpose**: Each `ResourceEntry` carries `properties["_source"]` so Module 4 can distinguish extended from core resources.

**Mechanism**: Convention-based. Each collector sets the tag in its normalize function:

```python
# In extended collectors (e.g., DynamoDbCollector):
entry = _normalize_to_resource_entry(...)
entry.properties["_source"] = "extended"

# In core collectors (retrofit):
entry = _normalize_to_resource_entry(...)
entry.properties["_source"] = "core"
```

Core collectors are retrofitted to set `"core"` on every `ResourceEntry` they emit. This is a one-line addition per normalize function.

---

### Component 6: CLI and Lambda Updates

**CLI** — add `--scan-profile` argument:

```python
parser.add_argument(
    "--scan-profile",
    choices=["core", "full"],
    default="core",
    help="Scan scope: 'core' (default, 13 services) or 'full' (core + 14 extended).",
)
```

**Lambda handler** — parse `scan_profile` from event parameters:

```python
if "scan_profile" in params:
    kwargs["scan_profile"] = params["scan_profile"]
```

---

### Component 7: Markdown Template Update

Add a conditional section to `acquirekit/outputs/templates/inventory_template.md`:

```jinja2
{% if scan_profile == "full" and extended_resources %}
## Extended Resources

> **Note:** Extended resources were not compared against the parent baseline.
> They are listed here for disposition planning during integration.

{% for resource_type, entries in extended_resources_by_type.items() %}
### {{ resource_type }}

| Region | Count |
|--------|-------|
{% for region, count in entries.items() %}
| {{ region }} | {{ count }} |
{% endfor %}

{% endfor %}
{% endif %}
```

---

## Data Models

### DiscoveryRequest (modified)

```python
class DiscoveryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    
    target_account_id: str = Field(..., pattern=r"^\d{12}$")
    role_arn: str = Field(..., pattern=r"^arn:aws:iam::\d{12}:role/.+$")
    external_id: str = Field(...)
    regions: list[str] | None = None
    output_dir: str = "./outputs"
    include_cost_data: bool = True
    cost_lookback_months: int = Field(default=3, ge=1, le=12)
    scan_profile: Literal["core", "full"] = "core"  # NEW
```

### EnvironmentInventory (modified)

```python
class EnvironmentInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")
    
    schema_version: str = "1.0"
    account_id: str = Field(..., pattern=r"^\d{12}$")
    scan_timestamp: datetime
    regions_scanned: list[str] = Field(default_factory=list)
    regions_skipped: list[str] = Field(default_factory=list)
    total_resources: int = Field(..., ge=0)
    resources_by_type: dict[str, int] = Field(default_factory=dict)
    resources: list[ResourceEntry] = Field(default_factory=list)
    vpcs: list[VpcSummary] = Field(default_factory=list)
    iam_roles: list[IamRoleSummary] = Field(default_factory=list)
    cost_summary: CostSummary | None = None
    cross_account_references: list[CrossAccountReference] = Field(default_factory=list)
    warnings: list[PartialDataWarning] = Field(default_factory=list)
    scan_duration_seconds: float = Field(..., ge=0.0)
    scan_profile: str = "core"  # NEW — str with default for backward compat
```

### Per-Collector API Call Table

| Collector | Scope | boto3 Service | API Calls | items_path | id_field | resource_type |
|-----------|-------|---------------|-----------|------------|----------|---------------|
| `DynamoDbCollector` | regional | `dynamodb` | `list_tables` → `describe_table` per table | `("TableNames",)` (string list) then direct call | `TableName` | `AWS::DynamoDB::Table` |
| `ElastiCacheCollector` | regional | `elasticache` | `describe_cache_clusters`, `describe_replication_groups` | `("CacheClusters",)`, `("ReplicationGroups",)` | `CacheClusterId`, `ReplicationGroupId` | `AWS::ElastiCache::CacheCluster`, `AWS::ElastiCache::ReplicationGroup` |
| `Route53Collector` | global | `route53` | `list_hosted_zones`, `list_resource_record_sets` per zone | `("HostedZones",)`, `("ResourceRecordSets",)` | `Id`, zone_id+name | `AWS::Route53::HostedZone`, `AWS::Route53::RecordSet` |
| `CloudFrontCollector` | global | `cloudfront` | `list_distributions` | `("DistributionList", "Items")` | `Id` | `AWS::CloudFront::Distribution` |
| `ElbCollector` | regional | `elbv2` | `describe_load_balancers` | `("LoadBalancers",)` | `LoadBalancerArn` | `AWS::ElasticLoadBalancingV2::LoadBalancer` |
| `EbsCollector` | regional | `ec2` | `describe_volumes` (filter: status=available) | `("Volumes",)` | `VolumeId` | `AWS::EC2::Volume` |
| `EfsCollector` | regional | `efs` | `describe_file_systems` | `("FileSystems",)` | `FileSystemId` | `AWS::EFS::FileSystem` |
| `SqsCollector` | regional | `sqs` | `list_queues` → `get_queue_attributes` per queue | `("QueueUrls",)` (string list) then direct call | queue URL | `AWS::SQS::Queue` |
| `SnsCollector` | regional | `sns` | `list_topics` → `get_topic_attributes` per topic | `("Topics",)` | `TopicArn` | `AWS::SNS::Topic` |
| `SecretsManagerCollector` | regional | `secretsmanager` | `list_secrets` | `("SecretList",)` | `ARN` | `AWS::SecretsManager::Secret` |
| `KmsCollector` | regional | `kms` | `list_keys` → `describe_key` per key | `("Keys",)` then direct call | `KeyId` | `AWS::KMS::Key` |
| `EcrCollector` | regional | `ecr` | `describe_repositories` | `("repositories",)` | `repositoryName` | `AWS::ECR::Repository` |
| `RedshiftCollector` | regional | `redshift` | `describe_clusters` | `("Clusters",)` | `ClusterIdentifier` | `AWS::Redshift::Cluster` |
| `OpenSearchCollector` | regional | `opensearch` | `list_domain_names` → `describe_domains` (batch) | `("DomainNames",)` then batch call | `DomainName` | `AWS::OpenSearchService::Domain` |

---

## Key Function Specifications

### Function 1: `DynamoDbCollector.collect`

```python
def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]
```

**Preconditions**:
- `region` is a valid AWS region code.
- `SessionManager` has live credentials.

**Postconditions**:
- Every emitted `ResourceEntry` has `region == region`, `resource_type == "AWS::DynamoDB::Table"`, and `properties["_source"] == "extended"`.
- `properties` contains: `table_name`, `table_status`, `billing_mode`, `key_schema`, `gsi_names`.
- Each `describe_table` failure produces one `PartialDataWarning`; the collector continues with the next table.
- Never invokes any mutating DynamoDB API.

**Algorithm**:
1. `_paginate_string_items(client, "list_tables", ("TableNames",), ...)` → list of table name strings.
2. For each table name, call `client.describe_table(TableName=name)`.
3. Normalize the `Table` dict into a `ResourceEntry` with `_source="extended"`.

---

### Function 2: `SqsCollector.collect`

```python
def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]
```

**Preconditions**: Same as above.

**Postconditions**:
- Every emitted `ResourceEntry` has `resource_type == "AWS::SQS::Queue"` and `properties["_source"] == "extended"`.
- `properties` contains: `queue_url`, `queue_arn`, `approximate_message_count`, `is_fifo`.
- The collector uses the queue URL as `resource_id` (SQS queues don't have a short ID).

**Algorithm**:
1. `_paginate_string_items(client, "list_queues", ("QueueUrls",), ...)` → list of queue URL strings.
2. For each URL, call `client.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])`.
3. Build `ResourceEntry` from the attributes dict.

---

### Function 3: `KmsCollector.collect`

```python
def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]
```

**Preconditions**: Same as above.

**Postconditions**:
- Only customer-managed keys (`KeyManager == "CUSTOMER"`) are included.
- Never invokes `kms:Decrypt`, `kms:Encrypt`, `kms:GenerateDataKey`, or any data-plane operation.
- `properties` contains: `key_id`, `arn`, `key_state`, `key_usage`, `description`, `creation_date`.

**Algorithm**:
1. `_collect_paginated(client, "list_keys", ("Keys",), ...)` → list of key metadata dicts.
2. For each key, call `client.describe_key(KeyId=key_id)`.
3. Filter: skip keys where `KeyMetadata.KeyManager != "CUSTOMER"`.
4. Normalize remaining into `ResourceEntry` with `_source="extended"`.

---

### Function 4: `SecretsManagerCollector.collect`

```python
def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]
```

**Preconditions**: Same as above.

**Postconditions**:
- Never invokes `secretsmanager:GetSecretValue` or any API that returns secret content.
- The serialized `ResourceEntry` never contains a key or value resembling a credential (Property 8 extended).
- `properties` contains: `secret_name`, `arn`, `last_rotated_date`, `rotation_enabled`, `description`.

**Algorithm**:
1. `_collect_paginated(client, "list_secrets", ("SecretList",), ...)` → list of secret metadata dicts.
2. Normalize each dict, keeping only metadata fields (name, ARN, rotation info, description).
3. Explicitly exclude any field that could contain secret values.

---

### Function 5: `Route53Collector.collect` (GlobalCollector)

```python
def collect(self) -> tuple[list[ResourceEntry], list[PartialDataWarning]]
```

**Preconditions**: `SessionManager` has live credentials.

**Postconditions**:
- Emits `ResourceEntry` for both hosted zones (`AWS::Route53::HostedZone`) and record sets (`AWS::Route53::RecordSet`).
- All entries have `region="global"` and `properties["_source"] = "extended"`.
- Zone properties: `zone_name`, `zone_id`, `record_count`, `is_private`.
- Record properties: `record_name`, `record_type`, `ttl`.

**Algorithm**:
1. `_collect_paginated(client, "list_hosted_zones", ("HostedZones",), ...)` → zone list.
2. For each zone, `_collect_paginated(client, "list_resource_record_sets", ("ResourceRecordSets",), ..., paginate_kwargs={"HostedZoneId": zone_id})`.
3. Normalize both into `ResourceEntry` items.


---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

The extended collectors inherit all 9 correctness properties from the Module 1 design (read-only invariant, aggregate consistency, region partition, defensive scan completion, ExternalId enforcement, schema round-trip, account-id consistency, no secret leakage, multi-region completeness). Below we document the **new** properties specific to the extended-collector feature plus how existing properties are extended.

### Property 10: Scan Profile Controls Collector Invocation

*For any* `DiscoveryRequest` with `scan_profile="core"`, the scanner SHALL invoke only core collectors and SHALL NOT invoke any extended collector. *For any* `DiscoveryRequest` with `scan_profile="full"`, the scanner SHALL invoke all core collectors followed by all extended collectors.

**Validates: Requirements 1.2, 1.3**

### Property 11: Source Tagging Invariant

*For any* `EnvironmentInventory` produced by `DiscoveryScanner.run`, every `ResourceEntry` in `inventory.resources` SHALL have `properties["_source"]` set to either `"core"` or `"extended"`. Specifically:
- Resources emitted by core collectors have `properties["_source"] == "core"`.
- Resources emitted by extended collectors have `properties["_source"] == "extended"`.

**Validates: Requirements 17.1, 17.2, 17.4**

### Property 12: Invalid Scan Profile Rejection

*For any* string value that is not `"core"` or `"full"`, constructing a `DiscoveryRequest` with that string as `scan_profile` SHALL raise a Pydantic `ValidationError` before any AWS API call is made.

**Validates: Requirements 1.6**

### Property 13: Scan Profile Recorded in Output

*For any* `DiscoveryRequest`, after `DiscoveryScanner.run` completes, `result.inventory.scan_profile` SHALL equal `request.scan_profile`.

**Validates: Requirements 1.7, 2.1**

### Property 14: Backward-Compatible Schema Round-Trip

*For any* valid `EnvironmentInventory` (whether produced by a core or full scan), serializing to JSON and parsing back SHALL produce an equal model. Additionally, a JSON payload that omits the `scan_profile` field SHALL parse successfully with `scan_profile` defaulting to `"core"`.

**Validates: Requirements 2.2, 2.3, 2.4** (extends Module 1 Property 6)

### Property 15: Extended Collector Defensive Completion

*For any* failure injected into a single extended collector, `DiscoveryScanner.run` with `scan_profile="full"` SHALL still return a valid `EnvironmentInventory` and SHALL surface a `PartialDataWarning` for the failed service. The scan SHALL NOT abort because of an extended collector failure.

**Validates: Requirements 3.3, 4.4, 5.5, 6.4, 7.3, 8.3, 9.3, 10.3, 11.3, 12.5, 13.5, 14.3, 15.3, 16.3** (extends Module 1 Property 4)

### Property 16: Extended Collector Read-Only Invariant

*For any* extended collector and any AWS API call made during its `collect(...)` execution, the API verb SHALL be one of `Describe*`, `Get*`, `List*`, `Search*`, or `Lookup*`. No mutating verb SHALL be invoked. In particular:
- `SecretsManagerCollector` never calls `GetSecretValue` or `PutSecretValue`.
- `KmsCollector` never calls `Decrypt`, `Encrypt`, or `GenerateDataKey`.

**Validates: Requirements 21.1, 21.2, 21.3, 21.4** (extends Module 1 Property 1)

### Property 17: No Secret Leakage from Extended Collectors

*For any* `EnvironmentInventory` produced by a full scan, the serialized JSON SHALL NOT contain AWS credential field names (`aws_session_token`, `aws_secret_access_key`) or secret values from Secrets Manager. The `SecretsManagerCollector` SHALL emit only metadata (name, ARN, rotation info) and never secret content.

**Validates: Requirements 12.3, 12.4, 13.4** (extends Module 1 Property 8)

### Property 18: Markdown Conditional Rendering

*For any* `EnvironmentInventory` where `scan_profile == "full"` and extended resources are present, the rendered Markdown report SHALL contain an "Extended Resources" section. *For any* inventory where `scan_profile == "core"`, the rendered Markdown SHALL NOT contain an "Extended Resources" section.

**Validates: Requirements 18.1, 18.3**

---

## Error Handling

Extended collectors inherit the same error handling strategy as core collectors (see Module 1 design §"Error Handling"). The key scenarios:

### Error Scenario 1: Extended Collector Permission Denied

**Condition**: An extended collector's API call returns `AccessDenied` or `UnauthorizedOperation` (e.g., the role lacks `dynamodb:ListTables`).

**Response**: `_collect_paginated` catches the `ClientError`, emits a `PartialDataWarning(service="dynamodb", region=region, error_code="AccessDenied")`, and returns `([], [warning])`. The scan continues with the next collector.

**Recovery**: The inventory is published with the warning. The operator can verify the role has the required permissions.

### Error Scenario 2: Extended Collector Service Not Available in Region

**Condition**: A service endpoint doesn't exist in the region (e.g., OpenSearch in an older region). `EndpointConnectionError` is raised.

**Response**: Caught at paginator construction level by `_collect_paginated`. One `PartialDataWarning` emitted. Scan continues.

**Recovery**: No action required. Expected for some region/service combinations.

### Error Scenario 3: Extended Collector Throttling

**Condition**: Extended collectors hit rate limits (more likely with 14 additional services per region).

**Response**: Handled by boto3's standard retry mode (`mode="standard", max_attempts=5`). If retries exhausted, converted to `PartialDataWarning`.

**Recovery**: Scan still produces partial results. The operator can re-run with `--regions` to target specific regions.

### Error Scenario 4: KMS/Secrets Manager Compliance Violation

**Condition**: A customer's KMS key policy denies `kms:DescribeKey` to the scan role (customer-specific key policy, not a permissions issue on the role itself).

**Response**: Per-key `PartialDataWarning`. Other keys in the region are still collected.

**Recovery**: The operator notes the warning and can coordinate with the customer to grant `DescribeKey` access if needed.

### Error Scenario 5: DynamoDB/SQS List-Then-Describe Race

**Condition**: A table/queue is deleted between `list_tables` and `describe_table` (race condition in active environments).

**Response**: `describe_table` returns `ResourceNotFoundException`. Caught per-item, emits one `PartialDataWarning`, continues to next item.

**Recovery**: No action needed — the resource no longer exists.

---

## Testing Strategy

### Unit Testing Approach

- **Tooling**: `pytest >= 7.0` with `moto >= 5.0` for AWS API mocking.
- **Test file**: `tests/unit/test_extended_collectors.py` (new file).
- **Scope per test**: One collector class per test function.
- **Coverage targets**:
  - Each of the 14 extended collectors has a happy-path test (moto-mocked resources) and a defensive-failure test (injected `AccessDenied`).
  - `DiscoveryScanner.run` with `scan_profile="full"` is tested end-to-end against a moto-mocked environment with at least one resource per extended service.
  - `scan_profile="core"` produces zero extended resources (regression).
  - Source tagging: every emitted `ResourceEntry` has `properties["_source"]` set correctly.
  - Schema backward compatibility: existing `inventory.json` (without `scan_profile`) parses successfully.

### Property-Based Testing Approach

- **Tooling**: `hypothesis >= 6.0`.
- **Minimum 100 iterations per property test**.
- **Properties to test**:

  | Property | Strategy |
  |----------|----------|
  | Property 10 (scan profile routing) | Generate random DiscoveryRequests; mock collectors to record invocations; verify correct set called |
  | Property 11 (source tagging) | Generate random ResourceEntry lists; run through collector wrappers; verify `_source` on every entry |
  | Property 12 (invalid rejection) | Generate random strings ∉ {"core", "full"}; verify ValidationError |
  | Property 13 (profile recorded) | Generate random requests; run scanner; verify `inventory.scan_profile == request.scan_profile` |
  | Property 14 (schema round-trip) | Generate random EnvironmentInventory with scan_profile field; serialize → deserialize → assert equality |
  | Property 15 (defensive completion) | Generate random failure injection points; verify scanner still returns valid inventory |
  | Property 16 (read-only) | Patch boto3 to record calls; run extended collectors; verify all calls are read-only verbs |
  | Property 17 (no secret leakage) | Generate random SecretsManager responses; verify serialized output has no credential fields |
  | Property 18 (markdown conditional) | Generate random inventories; render; verify section presence matches scan_profile |

- **Tag format**: `Feature: extended-discovery-collectors, Property {N}: {description}`

### Integration Testing Approach

- Full-profile scan against the sandbox account with the existing `AcquireKitReadOnlyRole` (which already has `SecurityAudit` + `ViewOnlyAccess`).
- Verify that at least one resource is discovered for services that exist in the sandbox (DynamoDB tables, SQS queues, etc.).
- Verify that the `_source` tag appears in the serialized JSON.
- Verify that existing integration tests pass unchanged (Requirement 19.3).

---

## Performance Considerations

- **Extended collectors add ~30-60 seconds** to a full-profile scan for a typical PropTech-sized account (few resources per extended service across 4-6 regions).
- **Still single-threaded** — same as core collectors. The sequential approach keeps API call rates predictable.
- **DynamoDB and SQS use list-then-describe** — two API calls per resource. For accounts with thousands of tables/queues, this could take longer. The paginated approach prevents memory issues.
- **OpenSearch uses batch describe** — `describe_domains` accepts up to 5 domain names per call, reducing total API calls.
- **Route 53 record sets** can be large (thousands per zone). The paginator handles this, but the resulting `ResourceEntry` list may be sizable. Consider adding a future `--skip-record-sets` flag if this becomes a problem.

---

## Security Considerations

- **Read-only enforcement**: Same three-layer approach as core collectors (IAM Deny policy + collector contract + agent prompt). Extended collectors add no new risk surface.
- **Secrets Manager safety**: The `SecretsManagerCollector` is explicitly prohibited from calling `GetSecretValue`. The design specifies `list_secrets` only, which returns metadata (name, ARN, rotation status) — never the secret content.
- **KMS safety**: The `KmsCollector` uses only `ListKeys` + `DescribeKey` (control plane). It never calls `Decrypt`, `Encrypt`, `GenerateDataKey`, or any data-plane operation.
- **No new IAM permissions required**: The `SecurityAudit` + `ViewOnlyAccess` managed policies cover `Describe*`, `List*`, and `Get*` for all 14 extended services. The `acquired_role.yaml` Deny policy must be extended to deny mutating actions for the new services (e.g., `dynamodb:CreateTable`, `elasticache:CreateCacheCluster`).

---

## Dependencies

### Internal (within AcquireKit)

| Dependency | Reason |
|------------|--------|
| `acquirekit.outputs.schemas.inventory_schema` | Extended `EnvironmentInventory` with `scan_profile` field |
| `acquirekit.agent.tools.discovery` | All extended collector classes live here (or new file) |
| `acquirekit.agent.session` | `SessionManager` for boto3 client construction |
| `acquirekit.outputs.templates.inventory_template.md` | Updated Jinja2 template with conditional extended section |

### External (Python packages — no new dependencies)

All required packages are already in `requirements.txt`:
- `boto3 >= 1.34.0` — new service clients (dynamodb, elasticache, route53, etc.)
- `pydantic >= 2.0` — `Literal` type for `scan_profile`
- `jinja2 >= 3.1` — conditional template rendering
- `hypothesis >= 6.0` — property-based tests for new properties

### AWS Dependencies (read-only — all covered by SecurityAudit + ViewOnlyAccess)

| Service | Required APIs |
|---------|---------------|
| DynamoDB | `ListTables`, `DescribeTable` |
| ElastiCache | `DescribeCacheClusters`, `DescribeReplicationGroups` |
| Route 53 | `ListHostedZones`, `ListResourceRecordSets` |
| CloudFront | `ListDistributions` |
| ELBv2 | `DescribeLoadBalancers` |
| EC2 (EBS) | `DescribeVolumes` |
| EFS | `DescribeFileSystems` |
| SQS | `ListQueues`, `GetQueueAttributes` |
| SNS | `ListTopics`, `GetTopicAttributes` |
| Secrets Manager | `ListSecrets` |
| KMS | `ListKeys`, `DescribeKey` |
| ECR | `DescribeRepositories` |
| Redshift | `DescribeClusters` |
| OpenSearch | `ListDomainNames`, `DescribeDomains` |
