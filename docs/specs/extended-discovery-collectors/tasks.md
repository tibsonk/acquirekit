# Implementation Plan: Extended Discovery Collectors

## Overview

This plan adds 14 optional extended resource collectors to AcquireKit's Module 1 Discovery scan. The implementation follows a strict dependency order: schema changes first, then registry + orchestration wiring, then source tagging retrofit, then CLI/Lambda updates, then individual collectors (parallelizable), and finally template updates and tests.

All code changes target `acquirekit/agent/tools/discovery.py` unless noted. Extended collectors follow the same defensive patterns as core collectors — never raise, emit `PartialDataWarning` on failure, read-only APIs only.

## Tasks

- [x] 1. Schema changes — DiscoveryRequest and EnvironmentInventory
  - [x] 1.1 Add `scan_profile` field to `DiscoveryRequest` model
    - In `acquirekit/agent/tools/discovery.py`, add `scan_profile: Literal["core", "full"] = "core"` to the `DiscoveryRequest` class
    - Import `Literal` from `typing` if not already imported
    - The field uses Pydantic's `Literal` type so invalid values raise `ValidationError` before any API call
    - _Requirements: 1.1, 1.6_

  - [x] 1.2 Add `scan_profile` field to `EnvironmentInventory` model
    - In `acquirekit/outputs/schemas/inventory_schema.py`, add `scan_profile: str = Field(default="core", description="Which scan profile produced this inventory: 'core' or 'full'.")`
    - Use `str` type (not `Literal`) with default `"core"` for backward compatibility — existing JSON without this field parses correctly
    - Verify `model_config = ConfigDict(extra="forbid")` is still present
    - _Requirements: 2.1, 2.2, 2.3, 2.4_

- [x] 2. Registry and scanner orchestration
  - [x] 2.1 Define `EXTENDED_REGIONAL_COLLECTORS` and `EXTENDED_GLOBAL_COLLECTORS` tuples
    - In `acquirekit/agent/tools/discovery.py`, add two module-level tuples after the existing `CORE_REGIONAL_COLLECTORS` tuple
    - `EXTENDED_REGIONAL_COLLECTORS: tuple[type, ...] = ()` — initially empty, populated as collectors are added
    - `EXTENDED_GLOBAL_COLLECTORS: tuple[type, ...] = ()` — initially empty
    - _Requirements: 20.1, 20.3, 20.4_

  - [x] 2.2 Add extended collector loop to `DiscoveryScanner.run`
    - In the per-region loop, after core regional collectors complete, add: `if request.scan_profile == "full": ...` block iterating `EXTENDED_REGIONAL_COLLECTORS`
    - After global collectors, add a second `if request.scan_profile == "full": ...` block iterating `EXTENDED_GLOBAL_COLLECTORS`
    - Each extended collector call is wrapped in try/except producing `PartialDataWarning` on failure (same pattern as core)
    - Use `self._call_with_refresh_retry(...)` for STS credential refresh handling
    - _Requirements: 1.2, 1.3, 20.1, 20.2_

  - [x] 2.3 Pass `scan_profile` to `EnvironmentInventory` construction
    - In the `DiscoveryScanner.run` finalization section, set `scan_profile=request.scan_profile` on the `EnvironmentInventory(...)` constructor call
    - _Requirements: 1.7, 2.1_

- [x] 3. Source tagging retrofit on core collectors
  - [x] 3.1 Add `properties["_source"] = "core"` to every core collector's normalize function
    - For each of the 13 core collector classes in `acquirekit/agent/tools/discovery.py`, find the point where `ResourceEntry` is created/returned and add `entry.properties["_source"] = "core"` (one-line per collector)
    - Core collectors: Ec2Instance, Vpc, SecurityGroup, Rds, Lambda, Ecs, Eks, CloudFormation, Config, ResourceExplorer, Iam, S3Bucket, CostExplorer
    - _Requirements: 17.2, 17.4_

- [x] 4. Checkpoint — Verify schema and orchestration changes
  - Ensure all existing tests in `tests/unit/test_discovery.py` pass unchanged
  - Verify `DiscoveryRequest(scan_profile="core")` and `DiscoveryRequest(scan_profile="full")` validate
  - Verify `DiscoveryRequest(scan_profile="invalid")` raises `ValidationError`
  - Ensure all tests pass, ask the user if questions arise.

- [x] 5. CLI and Lambda handler updates
  - [x] 5.1 Add `--scan-profile` argument to CLI entry point
    - In the `if __name__ == "__main__"` / `argparse` section of `acquirekit/agent/tools/discovery.py`, add `parser.add_argument("--scan-profile", choices=["core", "full"], default="core", help="Scan scope: 'core' (13 services) or 'full' (core + 14 extended).")`
    - Pass the parsed value into `DiscoveryRequest(scan_profile=args.scan_profile, ...)`
    - _Requirements: 1.4_

  - [x] 5.2 Add `scan_profile` parameter parsing to Lambda handler
    - In the Lambda handler function, extract `scan_profile` from `event["parameters"]` (or `event.get("parameters", {})`)
    - Default to `"core"` if not present
    - Pass into `DiscoveryRequest`
    - _Requirements: 1.5_

- [x] 6. Extended regional collectors — Database and caching services
  - [x] 6.1 Implement `DynamoDbCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "dynamodb"`
    - `collect(self, region: str)` → `list_tables` paginated → `describe_table` per table
    - Populate `ResourceEntry` with: `resource_type="AWS::DynamoDB::Table"`, properties: `table_name`, `table_status`, `billing_mode`, `key_schema`, `gsi_names`
    - Set `properties["_source"] = "extended"` on every entry
    - Wrap per-table `describe_table` in try/except → `PartialDataWarning` on `AccessDenied`/throttle
    - _Requirements: 3.1, 3.2, 3.3, 3.4_

  - [x] 6.2 Implement `ElastiCacheCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "elasticache"`
    - `collect(self, region: str)` → `describe_cache_clusters` + `describe_replication_groups`
    - Emit two resource types: `"AWS::ElastiCache::CacheCluster"` (properties: cluster_id, engine, engine_version, node_type, num_nodes) and `"AWS::ElastiCache::ReplicationGroup"` (properties: replication_group_id, description, member_clusters)
    - Set `properties["_source"] = "extended"` on every entry
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5_

  - [x] 6.3 Implement `RedshiftCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "redshift"`
    - `collect(self, region: str)` → `describe_clusters` paginated
    - Populate: `resource_type="AWS::Redshift::Cluster"`, properties: `cluster_identifier`, `node_type`, `number_of_nodes`, `db_name`, `cluster_status`, `vpc_id`, `encrypted`
    - Set `properties["_source"] = "extended"`
    - _Requirements: 15.1, 15.2, 15.3, 15.4_

  - [x] 6.4 Implement `OpenSearchCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "opensearch"`
    - `collect(self, region: str)` → `list_domain_names` → `describe_domains` (batch, up to 5 names per call)
    - Populate: `resource_type="AWS::OpenSearchService::Domain"`, properties: `domain_name`, `arn`, `engine_version`, `instance_type`, `instance_count`, `vpc_id`, `domain_status`
    - Set `properties["_source"] = "extended"`
    - _Requirements: 16.1, 16.2, 16.3, 16.4_

- [x] 7. Extended regional collectors — Networking and compute
  - [x] 7.1 Implement `ElbCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "elbv2"`
    - `collect(self, region: str)` → `describe_load_balancers` paginated
    - Populate: `resource_type="AWS::ElasticLoadBalancingV2::LoadBalancer"`, properties: `name`, `arn`, `type` (application/network), `scheme`, `vpc_id`, `state`, `dns_name`
    - Set `properties["_source"] = "extended"`
    - _Requirements: 7.1, 7.2, 7.3, 7.4_

  - [x] 7.2 Implement `EbsCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "ec2"` (uses ec2 client)
    - `collect(self, region: str)` → `describe_volumes` with filter `status=available` (standalone only)
    - Populate: `resource_type="AWS::EC2::Volume"`, properties: `volume_id`, `size_gib`, `volume_type`, `availability_zone`, `state`, `encrypted`
    - Set `properties["_source"] = "extended"`
    - _Requirements: 8.1, 8.2, 8.3, 8.4_

  - [x] 7.3 Implement `EfsCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "efs"`
    - `collect(self, region: str)` → `describe_file_systems` paginated
    - Populate: `resource_type="AWS::EFS::FileSystem"`, properties: `file_system_id`, `name` (from Name tag), `lifecycle_state`, `performance_mode`, `throughput_mode`
    - Set `properties["_source"] = "extended"`
    - _Requirements: 9.1, 9.2, 9.3, 9.4_

- [x] 8. Extended regional collectors — Messaging and events
  - [x] 8.1 Implement `SqsCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "sqs"`
    - `collect(self, region: str)` → `list_queues` paginated → `get_queue_attributes(AttributeNames=["All"])` per queue
    - Populate: `resource_type="AWS::SQS::Queue"`, properties: `queue_url`, `queue_arn`, `approximate_message_count`, `is_fifo`
    - Use queue URL as `resource_id` (SQS has no short ID)
    - Set `properties["_source"] = "extended"`
    - _Requirements: 10.1, 10.2, 10.3, 10.4_

  - [x] 8.2 Implement `SnsCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "sns"`
    - `collect(self, region: str)` → `list_topics` paginated → `get_topic_attributes` per topic
    - Populate: `resource_type="AWS::SNS::Topic"`, properties: `topic_arn`, `display_name`, `subscription_count`
    - Set `properties["_source"] = "extended"`
    - _Requirements: 11.1, 11.2, 11.3, 11.4_

- [x] 9. Extended regional collectors — Security and encryption
  - [x] 9.1 Implement `SecretsManagerCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "secretsmanager"`
    - `collect(self, region: str)` → `list_secrets` paginated (NEVER call `get_secret_value`)
    - Populate: `resource_type="AWS::SecretsManager::Secret"`, properties: `secret_name`, `arn`, `last_rotated_date`, `rotation_enabled`, `description`
    - CRITICAL: Must NOT invoke `GetSecretValue` or any API returning secret content
    - CRITICAL: Serialized ResourceEntry must not contain credential-like keys/values
    - Set `properties["_source"] = "extended"`
    - _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5, 12.6_

  - [x] 9.2 Implement `KmsCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "kms"`
    - `collect(self, region: str)` → `list_keys` paginated → `describe_key` per key → filter to `KeyManager == "CUSTOMER"` only
    - Populate: `resource_type="AWS::KMS::Key"`, properties: `key_id`, `arn`, `key_state`, `key_usage`, `description`, `creation_date`
    - CRITICAL: Must NOT invoke `Decrypt`, `Encrypt`, `GenerateDataKey`, or any data-plane KMS API
    - Set `properties["_source"] = "extended"`
    - _Requirements: 13.1, 13.2, 13.3, 13.4, 13.5, 13.6_

- [x] 10. Extended regional collectors — Container and storage
  - [x] 10.1 Implement `EcrCollector` class
    - Add class inheriting from `RegionalCollector` with `service_name = "ecr"`
    - `collect(self, region: str)` → `describe_repositories` paginated
    - Populate: `resource_type="AWS::ECR::Repository"`, properties: `repository_name`, `repository_uri`, `image_tag_mutability`, `created_at`
    - Set `properties["_source"] = "extended"`
    - _Requirements: 14.1, 14.2, 14.3, 14.4_

- [x] 11. Extended global collectors
  - [x] 11.1 Implement `Route53Collector` class (GlobalCollector)
    - Add class inheriting from `GlobalCollector` with `service_name = "route53"`
    - `collect(self)` → `list_hosted_zones` paginated → `list_resource_record_sets` per zone
    - Emit two resource types: `"AWS::Route53::HostedZone"` (properties: `zone_name`, `zone_id`, `record_count`, `is_private`) and `"AWS::Route53::RecordSet"` (properties: `record_name`, `record_type`, `ttl`)
    - All entries get `region="global"`
    - Set `properties["_source"] = "extended"` on every entry
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6_

  - [x] 11.2 Implement `CloudFrontCollector` class (GlobalCollector)
    - Add class inheriting from `GlobalCollector` with `service_name = "cloudfront"`
    - `collect(self)` → `list_distributions` paginated
    - Populate: `resource_type="AWS::CloudFront::Distribution"`, properties: `distribution_id`, `domain_name`, `status`, `origin_domain_names`, `enabled`
    - All entries get `region="global"`
    - Set `properties["_source"] = "extended"`
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5_

- [x] 12. Populate collector registry tuples
  - [x] 12.1 Update `EXTENDED_REGIONAL_COLLECTORS` and `EXTENDED_GLOBAL_COLLECTORS` with all implemented classes
    - Set `EXTENDED_REGIONAL_COLLECTORS = (DynamoDbCollector, ElastiCacheCollector, ElbCollector, EbsCollector, EfsCollector, SqsCollector, SnsCollector, SecretsManagerCollector, KmsCollector, EcrCollector, RedshiftCollector, OpenSearchCollector)`
    - Set `EXTENDED_GLOBAL_COLLECTORS = (Route53Collector, CloudFrontCollector)`
    - _Requirements: 20.1, 20.3_

- [x] 13. Checkpoint — Verify extended collectors wired correctly
  - Run existing tests to confirm no regression (Requirement 19)
  - Manually verify `DiscoveryScanner.run(scan_profile="core")` skips extended collectors
  - Ensure all tests pass, ask the user if questions arise.

- [x] 14. Markdown template update
  - [x] 14.1 Add conditional "Extended Resources" section to `acquirekit/outputs/templates/inventory_template.md`
    - Add Jinja2 block: `{% if scan_profile == "full" and extended_resources %}` → render "Extended Resources" heading
    - Group by `resource_type`, show count per type per region in a table
    - Include note: "Extended resources were not compared against the parent baseline"
    - Ensure section is NOT rendered when `scan_profile == "core"`
    - _Requirements: 18.1, 18.2, 18.3, 18.4_

  - [x] 14.2 Update the renderer to pass `extended_resources` context to template
    - In the rendering function, filter `inventory.resources` where `properties["_source"] == "extended"` and group by type/region
    - Pass `scan_profile`, `extended_resources`, and `extended_resources_by_type` to the Jinja2 template context
    - _Requirements: 18.1, 18.2_

- [x] 15. Checkpoint — Full feature functional verification
  - Ensure all existing tests still pass unchanged (Requirement 19.2, 19.3)
  - Ensure all tests pass, ask the user if questions arise.

- [x] 16. Unit tests for extended collectors
  - [x] 16.1 Write unit tests for schema changes and scan profile validation
    - Test `DiscoveryRequest(scan_profile="core")` validates successfully
    - Test `DiscoveryRequest(scan_profile="full")` validates successfully
    - Test `DiscoveryRequest(scan_profile="invalid")` raises `ValidationError`
    - Test `EnvironmentInventory` without `scan_profile` defaults to `"core"`
    - Test `EnvironmentInventory` with `scan_profile="full"` validates successfully
    - File: `tests/unit/test_extended_collectors.py`
    - _Requirements: 1.6, 2.1, 2.2, 19.4_

  - [x] 16.2 Write unit tests for each extended regional collector (moto-mocked)
    - One happy-path test per collector: create mocked resources, run collector, assert correct `resource_type`, properties, and `_source="extended"`
    - One defensive test per collector: inject `AccessDenied`, verify `PartialDataWarning` emitted, no exception raised
    - Collectors to test: DynamoDb, ElastiCache, Elb, Ebs, Efs, Sqs, Sns, SecretsManager, Kms, Ecr, Redshift, OpenSearch
    - File: `tests/unit/test_extended_collectors.py`
    - _Requirements: 3.1–3.4, 4.1–4.5, 7.1–7.4, 8.1–8.4, 9.1–9.4, 10.1–10.4, 11.1–11.4, 12.1–12.6, 13.1–13.6, 14.1–14.4, 15.1–15.4, 16.1–16.4_

  - [x] 16.3 Write unit tests for global extended collectors (moto-mocked)
    - Route53Collector: create hosted zone + records, run collector, assert both resource types emitted with `region="global"`
    - CloudFrontCollector: create distribution, run collector, assert `resource_type="AWS::CloudFront::Distribution"`
    - Defensive tests: inject AccessDenied for each
    - File: `tests/unit/test_extended_collectors.py`
    - _Requirements: 5.1–5.6, 6.1–6.5_

  - [x] 16.4 Write unit tests for scanner orchestration with scan_profile
    - Test `scan_profile="core"` produces zero extended resources
    - Test `scan_profile="full"` produces both core and extended resources
    - Test `inventory.scan_profile` matches `request.scan_profile`
    - Test source tagging: all core entries have `_source="core"`, all extended have `_source="extended"`
    - File: `tests/unit/test_extended_collectors.py`
    - _Requirements: 1.2, 1.3, 1.7, 17.1, 17.2, 17.4, 19.1_

  - [x] 16.5 Write unit tests for Markdown template conditional rendering
    - Test `scan_profile="full"` + extended resources → "Extended Resources" section present
    - Test `scan_profile="core"` → "Extended Resources" section NOT present
    - Test extended section groups by resource_type and shows per-region counts
    - File: `tests/unit/test_extended_collectors.py`
    - _Requirements: 18.1, 18.2, 18.3, 18.4_

- [x] 17. Property-based tests
  - [x] 17.1 Write property test for Property 10: Scan profile controls collector invocation
    - **Property 10: Scan Profile Controls Collector Invocation**
    - Generate random `DiscoveryRequest` with `scan_profile` ∈ {"core", "full"}; mock collectors to record invocations; verify that core profile invokes only core collectors and full profile invokes all
    - **Validates: Requirements 1.2, 1.3**
    - File: `tests/unit/test_extended_collectors.py`

  - [x] 17.2 Write property test for Property 11: Source tagging invariant
    - **Property 11: Source Tagging Invariant**
    - Generate random `ResourceEntry` lists; run through collector wrappers; verify every entry has `properties["_source"]` set to either `"core"` or `"extended"`
    - **Validates: Requirements 17.1, 17.2, 17.4**
    - File: `tests/unit/test_extended_collectors.py`

  - [x] 17.3 Write property test for Property 12: Invalid scan profile rejection
    - **Property 12: Invalid Scan Profile Rejection**
    - Generate random strings ∉ {"core", "full"} using `hypothesis.strategies.text()`; verify `DiscoveryRequest(scan_profile=s)` raises `ValidationError`
    - **Validates: Requirements 1.6**
    - File: `tests/unit/test_extended_collectors.py`

  - [x] 17.4 Write property test for Property 14: Backward-compatible schema round-trip
    - **Property 14: Backward-Compatible Schema Round-Trip**
    - Generate random `EnvironmentInventory` instances (with and without `scan_profile`); serialize to JSON → deserialize → assert model equality
    - **Validates: Requirements 2.2, 2.3, 2.4**
    - File: `tests/unit/test_extended_collectors.py`

  - [x] 17.5 Write property test for Property 15: Extended collector defensive completion
    - **Property 15: Extended Collector Defensive Completion**
    - Generate random failure injection points across extended collectors; verify scanner still returns valid `EnvironmentInventory` with `PartialDataWarning`
    - **Validates: Requirements 3.3, 4.4, 5.5, 6.4, 7.3, 8.3, 9.3, 10.3, 11.3, 12.5, 13.5, 14.3, 15.3, 16.3**
    - File: `tests/unit/test_extended_collectors.py`

  - [x] 17.6 Write property test for Property 17: No secret leakage from extended collectors
    - **Property 17: No Secret Leakage from Extended Collectors**
    - Generate random SecretsManager metadata responses; run SecretsManagerCollector; verify serialized output contains no credential field names (`aws_session_token`, `aws_secret_access_key`, `password`, `secret`)
    - **Validates: Requirements 12.3, 12.4, 13.4**
    - File: `tests/unit/test_extended_collectors.py`

  - [x] 17.7 Write property test for Property 18: Markdown conditional rendering
    - **Property 18: Markdown Conditional Rendering**
    - Generate random inventories with varying `scan_profile` and resource lists; render Markdown; verify "Extended Resources" section presence matches `scan_profile == "full"` AND extended resources present
    - **Validates: Requirements 18.1, 18.3**
    - File: `tests/unit/test_extended_collectors.py`

- [x] 18. Integration test with full scan profile
  - [x] 18.1 Write integration test exercising full-profile scan end-to-end
    - Use moto to mock all 14 extended services with at least one resource each
    - Run `DiscoveryScanner.run` with `scan_profile="full"`
    - Assert: all 14 extended resource types present, `_source="extended"` on each, `inventory.scan_profile == "full"`, Markdown report contains "Extended Resources" section
    - Assert: `total_resources` counts both core and extended, `resources_by_type` includes extended types
    - File: `tests/integration/test_extended_discovery_integration.py`
    - _Requirements: 1.3, 2.5, 2.6, 17.4, 18.1_

- [x] 19. Final checkpoint — Full regression verification
  - Run `pytest tests/unit/test_discovery.py` — must pass unchanged (Requirement 19.2)
  - Run `pytest tests/unit/test_extended_collectors.py` — all new tests pass
  - Run `pytest tests/integration/` — existing integration tests pass unchanged (Requirement 19.3)
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Each task references specific requirements for traceability
- Checkpoints ensure incremental validation
- Property tests validate universal correctness properties from the design document
- Unit tests validate specific examples and edge cases
- All 14 extended collectors are independent and can be implemented in any order after the registry (task 2) is wired
- The collectors use the same `_collect_paginated` / `_paginate_string_items` helpers and `_call_with_refresh_retry` pattern as core collectors
- Keep all collector classes in `acquirekit/agent/tools/discovery.py` for now (single import location); refactor to `extended_collectors.py` later if file becomes unwieldy

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1", "1.2"] },
    { "id": 1, "tasks": ["2.1", "3.1"] },
    { "id": 2, "tasks": ["2.2", "2.3", "5.1", "5.2"] },
    { "id": 3, "tasks": ["6.1", "6.2", "6.3", "6.4", "7.1", "7.2", "7.3", "8.1", "8.2", "9.1", "9.2", "10.1", "11.1", "11.2"] },
    { "id": 4, "tasks": ["12.1"] },
    { "id": 5, "tasks": ["14.1", "14.2"] },
    { "id": 6, "tasks": ["16.1", "16.2", "16.3", "16.4", "16.5"] },
    { "id": 7, "tasks": ["17.1", "17.2", "17.3", "17.4", "17.5", "17.6", "17.7"] },
    { "id": 8, "tasks": ["18.1"] }
  ]
}
```
