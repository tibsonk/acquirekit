# Implementation Plan: Module 1 — Discovery

## Overview

This plan converts the Module 1 Discovery design into discrete, isolation-executable coding
tasks. The execution order follows the Phase 1 MVP build order from `docs/project/structure.md`:
schema first, then session manager, then scanner core, then collectors, then renderer/template,
then entry points (Lambda + CLI), then tests and customer-facing CloudFormation.

Language: Python 3.11+ (Pydantic v2, boto3, Jinja2, hypothesis, moto). See `docs/project/tech.md`
for the full dependency list, all already pinned in `requirements.txt`.

Each task lists the files it touches, the EARS requirements it satisfies, and (where relevant) the
correctness property from `design.md` it validates. Tasks are ordered so that a sub-agent picking
any task in order can execute it without reading anything beyond `design.md`, `requirements.txt`,
and the files declared as inputs.

## Tasks

- [x] 1. Pre-flight: annotate design correctness properties with requirement back-references
  - Files: `docs/specs/module-1-discovery/design.md`
  - For each of the 9 entries in the `## Correctness Properties` section, add a `**Validates:
    Requirements X.Y**` line directly under the property title using the cross-reference table
    at the bottom of `requirements.md` (Property 1 → 6.1, 6.2, 6.3, 6.4; Property 2 → 7.4; etc.).
    This is a documentation-only edit; do not change property semantics.
  - _Requirements: cross-cutting traceability_

- [x] 2. Define the `EnvironmentInventory` Pydantic v2 contract
  - [x] 2.1 Implement core resource and warning models
    - Files: `acquirekit/outputs/schemas/inventory_schema.py`
    - Define `Severity` enum, `ResourceEntry` (with `model_config = ConfigDict(extra="forbid")`,
      `resource_type` regex `^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$`, `region` regex
      `^([a-z]{2}-[a-z]+-\d|global)$`), and `PartialDataWarning`. See design.md §"Data Models".
    - _Requirements: 5.1, 5.4, 5.5, 5.6, 7.8_

  - [x] 2.2 Implement VPC, IAM, cost, and cross-account sub-models
    - Files: `acquirekit/outputs/schemas/inventory_schema.py`
    - Add `SubnetSummary`, `VpcSummary`, `IamRoleSummary`, `MonthlyCostEntry`, `CostSummary`,
      `CrossAccountReference` per design.md §"Data Models". All models use Pydantic v2 with
      `extra="forbid"` and `Field(default_factory=list)` for list fields.
    - _Requirements: 3.8, 3.9, 4.3, 7.8_

  - [x] 2.3 Implement the top-level `EnvironmentInventory` aggregate
    - Files: `acquirekit/outputs/schemas/inventory_schema.py`
    - Define `EnvironmentInventory` with `schema_version = "1.0"` (literal default), `account_id`
      regex `^\d{12}$`, and a `model_validator(mode="after")` that enforces
      `total_resources == len(resources)`, the `resources_by_type` count invariant, and
      `set(regions_scanned).isdisjoint(regions_skipped)`.
    - _Requirements: 7.2, 7.3, 7.4, 7.7, 7.8, 10.5, 2.6_
    - _Validates: Property 2 (aggregate consistency), Property 3 (region partition), Property 6
      (schema round-trip)_

  - [x] 2.4 Define module-level error types
    - Files: `acquirekit/outputs/schemas/inventory_schema.py` (or new `acquirekit/agent/errors.py` — pick one
      and re-export from `acquirekit/agent/__init__.py`).
    - Define `STSAssumeRoleError`, `RegionEnumerationError`, `OutputWriteError`. `OutputWriteError`
      MUST carry the populated `EnvironmentInventory` as an attribute so callers can recover it.
    - _Requirements: 1.8, 2.3, 5.7, 7.6_

  - [x] 2.5 Property tests for the inventory schema
    - Files: `tests/unit/test_inventory_schema.py`
    - Use `hypothesis.strategies.builds` to generate random `ResourceEntry` lists, build an
      `EnvironmentInventory`, and assert (a) `total_resources == len(resources)`, (b)
      `resources_by_type[t] == sum(1 for r in resources if r.resource_type == t)`, (c)
      `regions_scanned ⟂ regions_skipped`, (d) round-trip equality
      `EnvironmentInventory.model_validate_json(model.model_dump_json()) == model`.
    - _Requirements: 7.4, 7.7, 7.8, 2.6_
    - _Validates: Property 2 (aggregate consistency), Property 3 (region partition), Property 6
      (schema round-trip)_

  - [x] 2.6 Property test for read-only verb classification utility
    - Files: `tests/unit/test_inventory_schema.py`
    - If a `READ_ONLY_VERBS` constant or `is_read_only_verb(api_name)` helper is exported, use
      hypothesis to generate random API names and assert that any name beginning with `Create`,
      `Update`, `Put`, `Delete`, `Run`, `Start`, `Stop`, `Terminate`, `Modify`, `Attach`,
      `Detach`, `Associate`, `Disassociate`, `Tag`, `Untag`, `Reboot`, `Reset`, or `Restore` is
      rejected.
    - _Requirements: 6.1, 6.2_
    - _Validates: Property 1 (read-only invariant)_

- [x] 3. Implement the cross-account `SessionManager`
  - [x] 3.1 Implement `SessionManager` core (assume, client factory, expiry, account_id)
    - Files: `acquirekit/agent/session.py`
    - Implement the protocol from design.md §"Component 1": `assume(role_arn, external_id,
      session_name)`, `client(service, region=None)`, `is_expired(skew_seconds=300)`,
      `account_id` and `expires_at` properties. Use `boto3.client("sts").assume_role(
      DurationSeconds=3600, ExternalId=...)` and configure every produced client with
      `botocore.config.Config(retries={"mode": "standard", "max_attempts": 5})`. After a
      successful assumption, call `sts.get_caller_identity()` once and cache the returned
      account ID. Idempotent: if creds are still live and not within the skew window, return the
      cached client.
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.6, 10.3_
    - _Validates: Property 7 (account-id consistency)_

  - [x] 3.2 Implement reactive credential refresh on `ExpiredToken`
    - Files: `acquirekit/agent/session.py`
    - Expose a `refresh()` method that re-runs `assume(...)` using the previously supplied
      `role_arn` and `external_id`. Document that callers must catch `ClientError` with code
      `ExpiredToken` or `InvalidClientTokenId`, call `refresh()`, and retry the failed call once.
    - _Requirements: 1.5_

  - [x] 3.3 Implement secret-redacting logger configuration
    - Files: `acquirekit/agent/session.py` (or `acquirekit/agent/logging_config.py` if you split it out — keep
      it inside `acquirekit/agent/` per structure.md, NOT inside `acquirekit/agent/tools/`).
    - Provide `get_logger(name)` returning a `logging.Logger` with a `Filter` that scrubs
      `aws_session_token`, `aws_secret_access_key`, `aws_access_key_id`, and the value of
      `external_id` from every record at every level (DEBUG and above). Do NOT store the
      external_id on the `SessionManager` instance.
    - _Requirements: 1.9, 11.4, 11.5_
    - _Validates: Property 8 (no secret leakage)_

  - [x] 3.4 Validate role ARN format and ExternalId in `assume`
    - Files: `acquirekit/agent/session.py`
    - In `assume(...)`, raise a `ValueError` (or `pydantic.ValidationError` if you wrap inputs in
      a model) when `role_arn` does not match `^arn:aws:iam::\d{12}:role/.+$` or
      `external_id.strip() == ""`. Wrap any `botocore.exceptions.ClientError` from
      `sts:AssumeRole` in `STSAssumeRoleError`.
    - _Requirements: 1.7, 1.8_
    - _Validates: Property 5 (ExternalId enforcement)_

  - [x] 3.5 Unit tests for `SessionManager`
    - Files: `tests/unit/test_session.py`
    - Use `moto.mock_aws` to stand up a mock STS endpoint. Test: (a) successful assume populates
      `account_id` from `get_caller_identity`, (b) `is_expired` returns True when within 300s of
      `Credentials.Expiration`, (c) re-`assume()` is called automatically when `client()` is
      requested while expired, (d) empty/whitespace ExternalId raises before any STS call,
      (e) AssumeRole `AccessDenied` surfaces as `STSAssumeRoleError`, (f) every produced client
      carries `Config.retries == {"mode": "standard", "max_attempts": 5}`.
    - _Requirements: 1.1, 1.4, 1.6, 1.7, 1.8, 10.3_
    - _Validates: Property 5, Property 7, Property 8_

- [x] 4. Implement `DiscoveryRequest` / `DiscoveryResult` and request validation
  - [x] 4.1 Define request and result Pydantic models
    - Files: `acquirekit/agent/tools/discovery.py`
    - Define `DiscoveryRequest` with `target_account_id: str`, `role_arn: str`, `external_id:
      str`, `regions: list[str] | None = None`, `output_dir: str = "./outputs"`,
      `include_cost_data: bool = True`, `cost_lookback_months: int = 3`. Add a `model_validator`
      that enforces (a) `external_id.strip() != ""` and (b) the 12-digit account ID embedded in
      `role_arn` equals `target_account_id`. Define `DiscoveryResult` per design.md.
    - _Requirements: 1.7, 9.2, 9.3, 10.1, 10.2_
    - _Validates: Property 5 (ExternalId enforcement), Property 7 (account-id consistency)_

  - [x] 4.2 Property test for `DiscoveryRequest` validation
    - Files: `tests/unit/test_discovery.py`
    - Use hypothesis to generate `(target_account_id, role_arn)` pairs where the embedded ID
      does/does not match, plus random whitespace ExternalIds. Assert mismatches and empty IDs
      raise `pydantic.ValidationError` BEFORE any AWS client is constructed.
    - _Requirements: 1.7, 10.1, 10.2_
    - _Validates: Property 5, Property 7_

- [x] 5. Implement the regional-collector contract and base helpers
  - [x] 5.1 Define `RegionalCollector` / `GlobalCollector` protocols and `_normalize_to_resource_entry`
    - Files: `acquirekit/agent/tools/discovery.py`
    - Implement the two `typing.Protocol` classes per design.md §"Component 3" and the helper
      `_normalize_to_resource_entry(resource_type, raw, region, id_field, arn_field=None)` that
      flattens AWS `Tags=[{Key,Value}]` lists into a dict and promotes id/arn to top-level
      fields.
    - _Requirements: 3.6, 3.7_

  - [x] 5.2 Implement `_collect_paginated` defensive paginator helper
    - Files: `acquirekit/agent/tools/discovery.py`
    - Implement the template from design.md §"Defensive Collector Algorithm": iterate a boto3
      paginator, normalize each item with `try/except`, append a `PartialDataWarning` for any
      item that fails normalization, and continue. Catch `EndpointConnectionError` and
      `ClientError` codes `AccessDenied`, `UnauthorizedOperation`, `OptInRequired` once at the
      paginator-construction level and convert them to a single warning each.
    - _Requirements: 3.5, 5.1, 5.2, 5.3, 5.4, 5.5_
    - _Validates: Property 4 (defensive scan completion)_

  - [x] 5.3 Property test for `_collect_paginated` defensive completion
    - Files: `tests/unit/test_discovery.py`
    - Use hypothesis to generate a fake paginator that injects an `AccessDenied`,
      `UnauthorizedOperation`, `OptInRequired`, `EndpointConnectionError`, or unexpected
      exception at a random page index. Assert: function never raises, returns a list of
      successfully normalized entries from earlier pages, and emits exactly one
      `PartialDataWarning` per failure.
    - _Requirements: 5.1, 5.4, 5.5_
    - _Validates: Property 4 (defensive scan completion)_

- [x] 6. Implement regional resource collectors (one class each)
  - [x] 6.1 Implement `Ec2InstanceCollector`, `VpcCollector`, `SecurityGroupCollector`
    - Files: `acquirekit/agent/tools/discovery.py`
    - Use boto3 paginators: `ec2.describe_instances`, `ec2.describe_vpcs` +
      `describe_subnets` + `describe_route_tables` + `describe_nat_gateways` +
      `describe_vpc_peering_connections`, `ec2.describe_security_groups`. The `VpcCollector`
      MUST also build `VpcSummary` objects so the scanner can populate
      `EnvironmentInventory.vpcs`. Resource types: `AWS::EC2::Instance`, `AWS::EC2::VPC`,
      `AWS::EC2::SecurityGroup`. Every emitted `ResourceEntry.region` equals the input region.
    - _Requirements: 3.1, 3.5, 3.6, 3.9_

  - [x] 6.2 Implement `RdsCollector`, `LambdaCollector`, `EcsCollector`, `EksCollector`
    - Files: `acquirekit/agent/tools/discovery.py`
    - Use boto3 paginators: `rds.describe_db_instances` + `describe_db_clusters`,
      `lambda.list_functions` + per-function `get_function_configuration` (selective: only when
      VPC config is present), `ecs.list_clusters` → `describe_clusters` → `list_services`,
      `eks.list_clusters` → `describe_cluster`. Resource types: `AWS::RDS::DBInstance`,
      `AWS::RDS::DBCluster`, `AWS::Lambda::Function`, `AWS::ECS::Cluster`, `AWS::ECS::Service`,
      `AWS::EKS::Cluster`. Per-resource enrichment failures emit warnings, never raise.
    - _Requirements: 3.1, 3.5, 3.6_

  - [x] 6.3 Implement `CloudFormationCollector`, `ConfigCollector`, `ResourceExplorerCollector`
    - Files: `acquirekit/agent/tools/discovery.py`
    - `cloudformation.describe_stacks` (paginator), `config.list_discovered_resources`
      (best-effort — Config may be disabled), `resource-explorer-2.search` (best-effort — index
      may not exist; on `ValidationException` emit one warning and return empty). Resource type
      for CloudFormation: `AWS::CloudFormation::Stack`. Config and Resource Explorer add
      `ResourceEntry`s with the upstream resource type.
    - _Requirements: 3.1, 3.5, 3.6_

- [x] 7. Implement global collectors
  - [x] 7.1 Implement `IamCollector`
    - Files: `acquirekit/agent/tools/discovery.py`
    - Use `iam.list_roles` (paginator) + per-role `get_role`, `list_attached_role_policies`,
      `list_role_policies`, `get_role_last_used`. Build one `IamRoleSummary` per role and one
      `ResourceEntry` of type `AWS::IAM::Role` with `region="global"`. Per-role enrichment
      failures emit warnings, never raise. Also list local `iam.list_policies(Scope='Local')`
      and emit `AWS::IAM::Policy` entries.
    - _Requirements: 3.2, 3.6, 3.8_

  - [x] 7.2 Implement `S3BucketCollector`
    - Files: `acquirekit/agent/tools/discovery.py`
    - `s3.list_buckets()` (global), then per-bucket `get_bucket_location` and a
      `safe_call`-wrapped enrichment loop for `get_bucket_encryption`,
      `get_public_access_block`, `get_bucket_policy`, `get_bucket_tagging`. Implement the
      location-normalization rule: a `LocationConstraint` of `None` or `""` MUST become
      `"us-east-1"`. Resource type: `AWS::S3::Bucket`. Each enrichment failure emits one
      warning and continues.
    - _Requirements: 3.2, 3.7_

  - [x] 7.3 Implement `CostExplorerCollector`
    - Files: `acquirekit/agent/tools/discovery.py`
    - When `include_cost_data=True`, call `ce.get_cost_and_usage` exactly ONCE with
      `Granularity="MONTHLY"`, `TimePeriod` covering the last `cost_lookback_months` calendar
      months, and `GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}]`. Return a populated
      `CostSummary`. When `include_cost_data=False`, the scanner SHALL NOT instantiate or invoke
      this collector and SHALL leave `cost_summary=None` (enforced in the scanner).
    - _Requirements: 3.3, 3.4, 12.3_

  - [x] 7.4 Implement `CrossAccountReferenceCollector`
    - Files: `acquirekit/agent/tools/discovery.py`
    - Pure derivation collector — takes the already-collected IAM roles and S3 buckets as
      input, scans `IamRoleSummary.trust_policy.Statement[*].Principal.AWS` and S3 bucket
      policy `Principal.AWS` for any 12-digit account ID that differs from the scanned
      `account_id`, and emits one `CrossAccountReference` per foreign principal. Set
      `relationship` to `"iam_trust_principal"` or `"s3_bucket_policy_principal"`. Skip roles
      whose trust policy was not collected; do NOT emit a duplicate warning.
    - _Requirements: 4.1, 4.2, 4.3, 4.4_

  - [x] 7.5 Property test for cross-account reference completeness
    - Files: `tests/unit/test_discovery.py`
    - Use hypothesis to generate IAM role lists with random AWS principals (mix of own-account
      and foreign 12-digit IDs). Assert: every foreign-account principal appears exactly once
      in the emitted `cross_account_references`, and own-account principals are never emitted.
    - _Requirements: 4.1, 4.3_

- [x] 8. Implement `DiscoveryScanner` orchestration
  - [x] 8.1 Implement region enumeration with fallback
    - Files: `acquirekit/agent/tools/discovery.py`
    - `DiscoveryScanner.list_enabled_regions()`: try `account.list_regions(
      RegionOptStatusContains=["ENABLED","ENABLED_BY_DEFAULT"])` first, fall back to
      `ec2.describe_regions(AllRegions=False)` on `ClientError`, raise `RegionEnumerationError`
      if both fail. Skip enumeration entirely when `request.regions` is a non-empty list.
    - _Requirements: 2.1, 2.2, 2.3, 2.4_
    - _Validates: Property 9 (multi-region completeness)_

  - [x] 8.2 Implement `DiscoveryScanner.run` core orchestration
    - Files: `acquirekit/agent/tools/discovery.py`
    - Implement the algorithm in design.md §"Main Discovery Algorithm": validate request →
      `session.assume(...)` → enumerate regions → per-region loop (run regional collectors
      sequentially, populate `vpcs`, append warnings, append region to `regions_scanned` or
      `regions_skipped`) → global collector loop (IAM, S3, optional Cost Explorer,
      CrossAccountReferences) → finalize aggregates (`total_resources`, `resources_by_type`,
      `scan_duration_seconds`) → set `account_id` from `session.account_id` → return
      `DiscoveryResult`. Region-level exceptions become a `PartialDataWarning(service="*")` and
      add the region to `regions_skipped`. Reactively call `session.refresh()` on `ExpiredToken`
      and retry once.
    - _Requirements: 1.5, 2.5, 2.6, 3.1, 3.2, 3.3, 3.4, 5.6, 5.7, 5.8, 7.4, 7.5, 10.4, 12.2_
    - _Validates: Property 1, Property 2, Property 3, Property 4, Property 9_

  - [x] 8.3 Property test: defensive scan completion
    - Files: `tests/unit/test_discovery.py`
    - Use hypothesis + monkeypatch to inject failures into a randomly chosen single collector
      (one of: AccessDenied at paginator construction, mid-page ClientError, unexpected
      `ValueError` in normalization, `EndpointConnectionError` for the entire region). Assert:
      `run(...)` returns a valid `EnvironmentInventory`, the failed service appears at least
      once in `warnings`, and other regions/services still produce resources.
    - _Requirements: 5.1, 5.4, 5.5, 5.6, 5.7, 5.8_
    - _Validates: Property 4 (defensive scan completion)_

  - [x] 8.4 Property test: read-only invariant
    - Files: `tests/unit/test_discovery.py`
    - Wrap `botocore.client.BaseClient._make_api_call` with a hypothesis-generated set of input
      requests. Record every `(service, operation_name)` pair invoked during a scan. Assert
      every recorded operation begins with one of `Describe`, `Get`, `List`, `Search`, `Lookup`,
      `AssumeRole`, or `GetCallerIdentity`. No mutating verb is ever observed.
    - _Requirements: 6.1, 6.2, 6.3_
    - _Validates: Property 1 (read-only invariant)_

  - [x] 8.5 Property test: account-id consistency
    - Files: `tests/unit/test_discovery.py`
    - Use hypothesis to generate valid `(account_id, role_arn)` pairs and assert
      `inventory.account_id` equals both the ID embedded in `role_arn` and the moto-mocked
      `sts:GetCallerIdentity` Account.
    - _Requirements: 10.1, 10.4, 10.5_
    - _Validates: Property 7 (account-id consistency)_

- [x] 9. Checkpoint — schema, session, and scanner core compile and tests pass
  - Run `python -m pytest tests/unit/test_inventory_schema.py tests/unit/test_session.py
    tests/unit/test_discovery.py -k "not integration"`. Ensure all tests pass, ask the user if
    questions arise.

- [x] 10. Implement the `InventoryRenderer` and Markdown template
  - [x] 10.1 Implement `InventoryRenderer.write_json`
    - Files: `acquirekit/outputs/__init__.py` (export) and a new `acquirekit/outputs/renderer.py`
    - `write_json(inventory, path)`: ensure `path.parent` exists, write
      `inventory.model_dump_json(indent=2)`, raise `OutputWriteError` (with the inventory
      attached) on `OSError`. Always returns `path`.
    - _Requirements: 7.1, 7.2, 7.5, 7.6, 11.1, 11.2_
    - _Validates: Property 6, Property 8_

  - [x] 10.2 Author the Jinja2 inventory Markdown template
    - Files: `acquirekit/outputs/templates/inventory_template.md`
    - Sections in this order: title (`# AcquireKit Inventory — Account {{ account_id }} —
      {{ scan_timestamp }}`), summary (total, by-type counts, regions covered), per-region
      breakdown, "VPCs and CIDR blocks", "IAM roles", optional cost summary (only when
      `cost_summary`), "Cross-Account References", "Partial Data Warnings" (only when
      `warnings`). The template MUST NOT reference `external_id`, `aws_session_token`, or
      `aws_secret_access_key` — those values are not in `EnvironmentInventory` to begin with;
      this is a defensive review item.
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7, 8.8, 8.9, 11.3_

  - [x] 10.3 Implement `InventoryRenderer.write_markdown`
    - Files: `acquirekit/outputs/renderer.py`
    - Construct `jinja2.Environment(loader=FileSystemLoader(template_dir),
      autoescape=False, undefined=jinja2.StrictUndefined)`, load `inventory_template.md`,
      render with the `EnvironmentInventory.model_dump()` dict, write to `path`. Raise
      `OutputWriteError` on `OSError`.
    - _Requirements: 8.1, 8.10, 7.6_

  - [x] 10.4 Unit tests for `InventoryRenderer`
    - Files: `tests/unit/test_renderer.py`
    - (a) Round-trip: write JSON, parse back, assert equality (Property 6). (b) Markdown
      contains all required sections per requirements 8.2–8.9 against a fixture inventory.
      (c) Read-only filesystem (use a tmp dir + `os.chmod` or a mocked `open` raising
      `OSError`) raises `OutputWriteError` and the exception carries the inventory.
      (d) Secret-leakage scan: render a fixture inventory and assert the strings
      `aws_session_token`, `aws_secret_access_key`, `aws_access_key_id`, and a known
      `external_id` test value never appear in either output.
    - _Requirements: 7.1, 7.6, 7.7, 8.1–8.10, 11.1, 11.2, 11.3_
    - _Validates: Property 6 (schema round-trip), Property 8 (no secret leakage)_

- [x] 11. Implement the dual entry points (Lambda handler + CLI)
  - [x] 11.1 Implement the `lambda_handler` for the AgentCore Gateway target `discovery`
    - Files: `acquirekit/agent/tools/discovery.py`
    - Parse the flat event (tool arguments) into a `DiscoveryRequest`,
      defaulting `output_dir="/tmp/outputs"` if not provided. Run the scanner. Return the
      summary dict from design.md §"As an AgentCore Gateway Lambda target"
      containing `account_id`, `total_resources`, `regions_scanned`,
      `warning_count`, `json_path`, `markdown_path`.
    - _Requirements: 9.1, 9.2, 9.4, 9.5, 12.1, 12.4_

  - [x] 11.2 Implement the CLI entry point `cli_main` and `__main__` guard
    - Files: `acquirekit/agent/tools/discovery.py`
    - `argparse` with `--target-account`, `--role-arn`, `--external-id`,
      `--regions` (nargs="*"), `--output-dir` default `./outputs`, `--no-cost`. Build a
      `DiscoveryRequest`, run, print `json_path`, `markdown_path`, resource count, and warning
      count, exit 0. Add `if __name__ == "__main__": raise SystemExit(cli_main())`.
    - _Requirements: 9.3, 9.4, 9.6_

  - [x] 11.3 Unit tests for the entry points
    - Files: `tests/unit/test_discovery.py`
    - (a) `lambda_handler` happy-path against a moto-mocked account; assert response shape
      matches the Gateway contract. (b) CLI: invoke via `subprocess.run([sys.executable, "-m",
      "acquirekit.agent.tools.discovery", ...])` against a moto-backed sandbox; assert exit code 0
      and stdout contains `json_path`. (c) Both entry points produce identical
      `EnvironmentInventory` JSON (excluding `scan_timestamp` and `scan_duration_seconds`).
    - _Requirements: 9.4, 9.5, 9.6_

- [x] 12. Author the customer-facing CloudFormation template for `AcquireKitReadOnlyRole`
  - Files: `acquirekit/iam/acquired_role.yaml` (and keep `acquirekit/iam/acquired_role.json` as an exported
    sibling if existing modules reference it).
  - Single-file CloudFormation template parameterized with `ParentAccountId` and `ExternalId`.
    Trust policy: `Principal: {AWS: arn:aws:iam::${ParentAccountId}:root}` with
    `Condition: {StringEquals: {sts:ExternalId: ${ExternalId}}}`. Managed policies:
    `arn:aws:iam::aws:policy/SecurityAudit`,
    `arn:aws:iam::aws:policy/job-function/ViewOnlyAccess`. Inline policy with explicit `Deny *`
    on the verb prefixes from requirement 6.2 (Create*, Update*, Put*, Delete*, Run*, Start*,
    Stop*, Terminate*, Modify*, Attach*, Detach*, Associate*, Disassociate*, Tag*, Untag*,
    Reboot*, Reset*, Restore*) over `Resource: "*"`. Outputs: `RoleArn`.
  - _Requirements: 6.4_

- [x] 13. Author moto fixtures and the integration test
  - [x] 13.1 Build the multi-region moto fixture
    - Files: `tests/fixtures/sample_account_data.json`,
      `tests/fixtures/expected_inventory.json`, `tests/conftest.py`
    - `conftest.py` provides a `moto_acquired_account` pytest fixture that uses
      `moto.mock_aws()` to populate two regions (e.g., `us-east-1`, `us-west-2`) with: 2 VPCs
      (one with a peering connection to a foreign account), 15 EC2 instances, 3 RDS instances,
      ~5 IAM roles (one with a trust principal in a foreign account), 4 S3 buckets (one with a
      bucket policy granting access to a foreign account), 1 Lambda function. The
      `sample_account_data.json` defines the inputs; `expected_inventory.json` is the expected
      output (with `scan_timestamp` and `scan_duration_seconds` masked).
    - _Requirements: 3.1, 3.2, 4.1, 4.2_

  - [x] 13.2 Implement the end-to-end integration test
    - Files: `tests/integration/test_end_to_end.py`
    - Using the `moto_acquired_account` fixture, instantiate `DiscoveryScanner(SessionManager())`
      with a `DiscoveryRequest` pointing at the mocked role ARN. Run, then assert: (a) the JSON
      file exists and `model_validate_json` round-trips (Property 6), (b) `account_id` matches
      the role ARN's embedded ID (Property 7), (c) `regions_scanned` covers both fixture
      regions and is disjoint from `regions_skipped` (Property 3, Property 9), (d) the
      foreign-account principal from the fixture appears as a
      `CrossAccountReference`, (e) the rendered Markdown contains every required section, (f)
      the Markdown and JSON contain none of the secret-leakage substrings (Property 8). Mask
      `scan_timestamp` and `scan_duration_seconds` before comparing to
      `expected_inventory.json`.
    - _Requirements: 3.1, 3.2, 4.1, 4.2, 7.1, 7.7, 8.1–8.9, 10.4, 11.1–11.3_
    - _Validates: Property 2, Property 3, Property 6, Property 7, Property 8, Property 9_

  - [x] 13.3 Empty-account and all-deny defensive integration tests
    - Files: `tests/integration/test_end_to_end.py`
    - (a) Empty-account: moto account with zero resources — assert `total_resources == 0`,
      `regions_scanned` non-empty, no exceptions. (b) All-deny: monkeypatch every collector's
      first AWS call to raise `AccessDenied` — assert `total_resources == 0`, `warnings`
      non-empty, `run(...)` does NOT raise.
    - _Requirements: 5.7, 5.8_
    - _Validates: Property 4 (defensive scan completion)_

- [x] 14. Final checkpoint — full test suite passes and module is wired
  - Run `python -m pytest tests/ -v`. Confirm all non-optional tasks compile and tests pass.
    Confirm `python -m acquirekit.agent.tools.discovery --help` prints the expected CLI signature.
    Ask the user if any question arises before declaring Module 1 complete.

## Notes

- Tasks marked with `*` are optional test tasks. The core implementation (non-`*` tasks) MUST
  be executed to produce a working module; the `*` tasks add property-based and unit test
  coverage and SHOULD be executed for full validation against the 9 correctness properties.
- `Validates:` lines reference properties from `design.md §"Correctness Properties"`. After
  task 1 is complete, those property entries also carry back-references to the EARS clauses,
  giving full bidirectional traceability requirements ↔ properties ↔ tests.
- Module 3 (`acquirekit/agent/tools/conflicts.py`) and the parent CDK stacks are out of scope for this
  spec — they are tracked separately under their own specs.

## Task Dependency Graph

The graph below shows execution order and parallelism opportunities for the leaf sub-tasks
(decimal-numbered items). Top-level parent tasks and checkpoint tasks (9, 14) are not included.
Tasks within the same wave can run in parallel; tasks in wave N depend on the completion of all
tasks in waves 0..N-1.

```mermaid
graph TD
    %% Wave 0 — pre-flight + schema foundation
    T1[1. Annotate design properties]
    T21[2.1 ResourceEntry + warning models]

    %% Wave 1 — schema sub-models depend on 2.1
    T22[2.2 VPC/IAM/Cost/CrossAcct models]

    %% Wave 2 — top-level inventory + errors depend on sub-models
    T23[2.3 EnvironmentInventory aggregate]
    T24[2.4 Module errors]

    %% Wave 3 — schema property tests + session core
    T25[2.5* Schema property tests]
    T26[2.6* Read-only verb classification test]
    T31[3.1 SessionManager core]

    %% Wave 4 — session refinements depend on 3.1
    T32[3.2 Reactive credential refresh]
    T33[3.3 Secret-redacting logger]
    T34[3.4 ARN/ExternalId validation]

    %% Wave 5 — session tests + request models
    T35[3.5* SessionManager unit tests]
    T41[4.1 DiscoveryRequest/Result + validation]

    %% Wave 6 — request property test + collector contract
    T42[4.2* DiscoveryRequest property test]
    T51[5.1 Collector protocols + normalize helper]

    %% Wave 7 — paginator helper depends on 5.1
    T52[5.2 _collect_paginated helper]

    %% Wave 8 — paginator test + all collectors depend on 5.2
    T53[5.3* _collect_paginated property test]
    T61[6.1 EC2/VPC/SG collectors]
    T62[6.2 RDS/Lambda/ECS/EKS collectors]
    T63[6.3 CFN/Config/ResourceExplorer collectors]
    T71[7.1 IamCollector]
    T72[7.2 S3BucketCollector]
    T73[7.3 CostExplorerCollector]

    %% Wave 9 — cross-account collector depends on IAM + S3
    T74[7.4 CrossAccountReferenceCollector]

    %% Wave 10 — cross-account test + scanner orchestration
    T75[7.5* Cross-account property test]
    T81[8.1 Region enumeration + fallback]

    %% Wave 11 — scanner.run depends on every collector + region enumeration
    T82[8.2 DiscoveryScanner.run orchestration]

    %% Wave 12 — scanner property tests
    T83[8.3* Defensive completion test]
    T84[8.4* Read-only invariant test]
    T85[8.5* Account-id consistency test]

    %% Wave 13 — renderer JSON + Markdown template authored in parallel
    T101[10.1 Renderer.write_json]
    T102[10.2 Inventory Jinja2 template]

    %% Wave 14 — Markdown renderer needs JSON renderer + template
    T103[10.3 Renderer.write_markdown]

    %% Wave 15 — renderer tests + entry points depend on renderer + scanner
    T104[10.4* Renderer unit tests]
    T111[11.1 lambda_handler]
    T112[11.2 CLI entry point]

    %% Wave 16 — entry-point tests
    T113[11.3* Entry-point unit tests]

    %% Wave 17 — IaC + integration fixture (independent of code path)
    T12[12. acquired_role.yaml CFN]
    T131[13.1 moto fixture]

    %% Wave 18 — integration test depends on fixture + entry points + renderer
    T132[13.2 End-to-end integration test]

    %% Wave 19 — defensive integration tests
    T133[13.3* Empty + all-deny integration tests]

    %% Edges — schema graph
    T21 --> T22
    T22 --> T23
    T22 --> T24
    T23 --> T25
    T23 --> T26
    T23 --> T31
    T24 --> T31

    %% Edges — session graph
    T31 --> T32
    T31 --> T33
    T31 --> T34
    T32 --> T35
    T33 --> T35
    T34 --> T35
    T34 --> T41

    %% Edges — request + collector contract
    T41 --> T42
    T41 --> T51
    T31 --> T51
    T51 --> T52
    T52 --> T53
    T52 --> T61
    T52 --> T62
    T52 --> T63
    T52 --> T71
    T52 --> T72
    T52 --> T73

    %% Edges — derived collector + scanner
    T71 --> T74
    T72 --> T74
    T74 --> T75
    T31 --> T81
    T61 --> T82
    T62 --> T82
    T63 --> T82
    T71 --> T82
    T72 --> T82
    T73 --> T82
    T74 --> T82
    T81 --> T82
    T82 --> T83
    T82 --> T84
    T82 --> T85

    %% Edges — renderer + entry points
    T23 --> T101
    T23 --> T102
    T101 --> T103
    T102 --> T103
    T103 --> T104
    T82 --> T111
    T82 --> T112
    T103 --> T111
    T103 --> T112
    T111 --> T113
    T112 --> T113

    %% Edges — integration
    T111 --> T132
    T112 --> T132
    T103 --> T132
    T131 --> T132
    T132 --> T133
```

Wave summary (linear interpretation; tasks marked `*` are optional but kept in-graph so that
parallel test execution is visible):

```json
{
  "waves": [
    { "id": 0, "tasks": ["1", "2.1"] },
    { "id": 1, "tasks": ["2.2"] },
    { "id": 2, "tasks": ["2.3", "2.4"] },
    { "id": 3, "tasks": ["2.5", "2.6", "3.1"] },
    { "id": 4, "tasks": ["3.2", "3.3", "3.4"] },
    { "id": 5, "tasks": ["3.5", "4.1"] },
    { "id": 6, "tasks": ["4.2", "5.1"] },
    { "id": 7, "tasks": ["5.2"] },
    { "id": 8, "tasks": ["5.3", "6.1", "6.2", "6.3", "7.1", "7.2", "7.3", "12", "13.1"] },
    { "id": 9, "tasks": ["7.4", "8.1"] },
    { "id": 10, "tasks": ["7.5", "8.2"] },
    { "id": 11, "tasks": ["8.3", "8.4", "8.5", "10.1", "10.2"] },
    { "id": 12, "tasks": ["10.3"] },
    { "id": 13, "tasks": ["10.4", "11.1", "11.2"] },
    { "id": 14, "tasks": ["11.3", "13.2"] },
    { "id": 15, "tasks": ["13.3"] }
  ]
}
```
