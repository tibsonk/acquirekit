# Requirements Document

## Introduction

This document specifies the requirements for adding optional "extended" resource collectors to AcquireKit's Module 1 Discovery scan. The core discovery scan currently inventories 13 AWS services (EC2, VPC, Security Groups, RDS, Lambda, ECS, EKS, IAM, S3, CloudFormation, Config, Resource Explorer, Cost Explorer). Extended collectors add coverage for 14 additional AWS services that are relevant to M&A integration planning but are not required for the MVP conflict-detection workflow.

Extended collectors are opt-in. The operator controls whether they run via a `--scan-profile` CLI flag or a `scan_profile` Lambda parameter. The default profile (`core`) preserves current behaviour unchanged; the `full` profile runs both core and extended collectors. This design ensures backward compatibility with existing consumers and test suites while providing richer inventory data when requested.

Each extended collector follows the same defensive protocol (never raises, emits `PartialDataWarning` on failure) established for core collectors. Extended resources are tagged in the inventory so downstream modules can distinguish them from core resources without schema changes that would break existing consumers.

## Glossary

- **Scan_Profile**: An enumeration controlling which collectors run during a discovery scan. Values: `core` (default — only the 13 existing collectors) or `full` (core collectors plus all extended collectors).
- **Extended_Collector**: A `RegionalCollector` or `GlobalCollector` implementation covering an AWS service outside the core 13. Follows the same `collect` protocol and defensive pattern as core collectors.
- **Core_Collector**: Any of the 13 existing collector classes defined in `acquirekit/agent/tools/discovery.py` (Ec2Instance, SecurityGroup, Vpc, Rds, Lambda, Ecs, Eks, CloudFormation, Config, ResourceExplorer, Iam, S3Bucket, CostExplorer).
- **Resource_Source_Tag**: A metadata annotation on each `ResourceEntry` that records whether the resource was discovered by a core collector or an extended collector. Stored in `ResourceEntry.properties["_source"]` as `"core"` or `"extended"`.
- **DiscoveryRequest**: The Pydantic-validated input to `DiscoveryScanner.run`. Extended with an optional `scan_profile` field defaulting to `"core"`.
- **EnvironmentInventory**: The top-level Pydantic v2 output model. Extended with an optional `scan_profile` field recording which profile was used.
- **PartialDataWarning**: A Pydantic model recording one collector failure with `service`, `region`, optional `resource_id`, optional `error_code`, and `message`.
- **Markdown_Report**: The Jinja2-rendered human-readable report written alongside the JSON inventory.
- **Module_4_Merge_Plan**: The downstream consumer that uses the resource source tag to distinguish extended resources and recommend "determine disposition during integration" rather than comparing against the parent baseline.
- **DiscoveryScanner**: The orchestrator class in `acquirekit/agent/tools/discovery.py` that drives collectors and aggregates results.
- **SessionManager**: The component that owns `sts:AssumeRole` and produces `boto3` clients for collectors.

## Requirements

### Requirement 1: Scan Profile Selection via CLI and Lambda

**User Story:** As an operator running AcquireKit, I want to choose between a core-only scan and a full scan (core + extended services) via a single flag, so that I can control scan scope without modifying code.

#### Acceptance Criteria

1. THE DiscoveryRequest model SHALL include a `scan_profile` field of type `Literal["core", "full"]` with a default value of `"core"`.
2. WHEN `scan_profile` is `"core"`, THE DiscoveryScanner SHALL invoke only Core_Collectors and SHALL NOT invoke any Extended_Collector.
3. WHEN `scan_profile` is `"full"`, THE DiscoveryScanner SHALL invoke all Core_Collectors followed by all Extended_Collectors.
4. THE CLI entry point SHALL accept a `--scan-profile` argument with choices `core` and `full`, defaulting to `core`.
5. THE Lambda handler SHALL parse a `scan_profile` parameter from `event["parameters"]` with the same choices and default.
6. IF `scan_profile` contains a value other than `"core"` or `"full"`, THEN THE DiscoveryRequest SHALL raise a Pydantic `ValidationError` before any AWS API call is made.
7. WHEN the DiscoveryScanner completes a scan, THE EnvironmentInventory SHALL record the `scan_profile` value that was used.

### Requirement 2: EnvironmentInventory Schema Backward Compatibility

**User Story:** As a Module 2, 3, or 4 consumer that does not know about extended collectors, I want the EnvironmentInventory schema to remain backward-compatible so that my existing code continues to work without modification.

#### Acceptance Criteria

1. THE EnvironmentInventory model SHALL add `scan_profile` as an optional field with a default value of `"core"`.
2. WHEN an existing consumer parses an `inventory.json` that does not contain a `scan_profile` key, THE EnvironmentInventory model SHALL validate successfully with `scan_profile` defaulting to `"core"`.
3. WHEN an existing consumer parses an `inventory.json` produced by a `full` scan, THE EnvironmentInventory model SHALL validate successfully and SHALL include extended resources in the `resources` list.
4. THE EnvironmentInventory model SHALL continue to declare `model_config = ConfigDict(extra="forbid")` so that unknown fields are rejected.
5. THE `total_resources` field SHALL count both core and extended resources.
6. THE `resources_by_type` dict SHALL include entries for extended resource types alongside core resource types.

### Requirement 3: Extended Collector — DynamoDB Tables

**User Story:** As an operator assessing an acquired account, I want to discover all DynamoDB tables so that the merge plan can account for database workloads that may need migration or consolidation.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE DynamoDbCollector SHALL enumerate all DynamoDB tables in that region using `dynamodb.list_tables` and `dynamodb.describe_table`.
2. WHEN the DynamoDbCollector records a table, THE collector SHALL set `resource_type` to `"AWS::DynamoDB::Table"` and SHALL populate `properties` with table name, table status, billing mode, key schema, and global secondary index names.
3. IF the DynamoDbCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue with the next table or region.
4. THE DynamoDbCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 4: Extended Collector — ElastiCache Clusters

**User Story:** As an operator assessing an acquired account, I want to discover all ElastiCache clusters and replication groups so that the merge plan can identify caching infrastructure that may need network reconfiguration.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE ElastiCacheCollector SHALL enumerate all ElastiCache clusters using `elasticache.describe_cache_clusters` and all replication groups using `elasticache.describe_replication_groups`.
2. WHEN the ElastiCacheCollector records a cluster, THE collector SHALL set `resource_type` to `"AWS::ElastiCache::CacheCluster"` and SHALL populate `properties` with cluster ID, engine, engine version, node type, and number of nodes.
3. WHEN the ElastiCacheCollector records a replication group, THE collector SHALL set `resource_type` to `"AWS::ElastiCache::ReplicationGroup"` and SHALL populate `properties` with replication group ID, description, and member clusters.
4. IF the ElastiCacheCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
5. THE ElastiCacheCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 5: Extended Collector — Route 53 Hosted Zones and Record Sets

**User Story:** As an operator assessing an acquired account, I want to discover all Route 53 hosted zones and their record sets so that the merge plan can identify DNS assets that need delegation changes or consolidation.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"`, THE Route53Collector SHALL enumerate all hosted zones using `route53.list_hosted_zones` and for each zone enumerate record sets using `route53.list_resource_record_sets`.
2. WHEN the Route53Collector records a hosted zone, THE collector SHALL set `resource_type` to `"AWS::Route53::HostedZone"` and SHALL populate `properties` with zone name, zone ID, record count, and whether the zone is private.
3. WHEN the Route53Collector records a record set, THE collector SHALL set `resource_type` to `"AWS::Route53::RecordSet"` and SHALL populate `properties` with record name, type, and TTL.
4. THE Route53Collector SHALL implement the `GlobalCollector` protocol because Route 53 is a global service.
5. IF the Route53Collector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
6. THE Route53Collector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 6: Extended Collector — CloudFront Distributions

**User Story:** As an operator assessing an acquired account, I want to discover all CloudFront distributions so that the merge plan can account for CDN configurations that reference origins in the acquired account.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"`, THE CloudFrontCollector SHALL enumerate all CloudFront distributions using `cloudfront.list_distributions`.
2. WHEN the CloudFrontCollector records a distribution, THE collector SHALL set `resource_type` to `"AWS::CloudFront::Distribution"` and SHALL populate `properties` with distribution ID, domain name, status, origin domain names, and whether the distribution is enabled.
3. THE CloudFrontCollector SHALL implement the `GlobalCollector` protocol because CloudFront is a global service.
4. IF the CloudFrontCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
5. THE CloudFrontCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 7: Extended Collector — Elastic Load Balancing (ALB/NLB)

**User Story:** As an operator assessing an acquired account, I want to discover all Application Load Balancers and Network Load Balancers so that the merge plan can identify load balancer configurations that may have cross-VPC dependencies.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE ElbCollector SHALL enumerate all load balancers using `elbv2.describe_load_balancers`.
2. WHEN the ElbCollector records a load balancer, THE collector SHALL set `resource_type` to `"AWS::ElasticLoadBalancingV2::LoadBalancer"` and SHALL populate `properties` with load balancer name, ARN, type (application or network), scheme, VPC ID, state, and DNS name.
3. IF the ElbCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
4. THE ElbCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 8: Extended Collector — Standalone EBS Volumes

**User Story:** As an operator assessing an acquired account, I want to discover standalone EBS volumes (not attached to running instances) so that the merge plan can identify orphaned storage that may need disposition decisions.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE EbsCollector SHALL enumerate EBS volumes using `ec2.describe_volumes` and SHALL include only volumes whose `Attachments` list is empty (status `available`).
2. WHEN the EbsCollector records a volume, THE collector SHALL set `resource_type` to `"AWS::EC2::Volume"` and SHALL populate `properties` with volume ID, size in GiB, volume type, availability zone, state, and encryption status.
3. IF the EbsCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
4. THE EbsCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 9: Extended Collector — EFS File Systems

**User Story:** As an operator assessing an acquired account, I want to discover all EFS file systems so that the merge plan can identify shared storage that may need access-point or mount-target reconfiguration during integration.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE EfsCollector SHALL enumerate all EFS file systems using `efs.describe_file_systems`.
2. WHEN the EfsCollector records a file system, THE collector SHALL set `resource_type` to `"AWS::EFS::FileSystem"` and SHALL populate `properties` with file system ID, name (from `Name` tag), lifecycle state, performance mode, and throughput mode.
3. IF the EfsCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
4. THE EfsCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 10: Extended Collector — SQS Queues

**User Story:** As an operator assessing an acquired account, I want to discover all SQS queues so that the merge plan can identify messaging infrastructure that may have cross-account access policies.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE SqsCollector SHALL enumerate all SQS queues using `sqs.list_queues` and retrieve attributes using `sqs.get_queue_attributes`.
2. WHEN the SqsCollector records a queue, THE collector SHALL set `resource_type` to `"AWS::SQS::Queue"` and SHALL populate `properties` with queue URL, queue ARN, approximate message count, and whether the queue is FIFO.
3. IF the SqsCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
4. THE SqsCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 11: Extended Collector — SNS Topics

**User Story:** As an operator assessing an acquired account, I want to discover all SNS topics so that the merge plan can identify notification infrastructure that may need subscription updates during integration.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE SnsCollector SHALL enumerate all SNS topics using `sns.list_topics` and retrieve attributes using `sns.get_topic_attributes`.
2. WHEN the SnsCollector records a topic, THE collector SHALL set `resource_type` to `"AWS::SNS::Topic"` and SHALL populate `properties` with topic ARN, display name, and subscription count.
3. IF the SnsCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
4. THE SnsCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 12: Extended Collector — Secrets Manager (Metadata Only)

**User Story:** As an operator assessing an acquired account, I want to discover all Secrets Manager secrets (metadata only) so that the merge plan can identify secrets that may need rotation or ownership transfer, without ever exposing secret values.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE SecretsManagerCollector SHALL enumerate all secrets using `secretsmanager.list_secrets`.
2. WHEN the SecretsManagerCollector records a secret, THE collector SHALL set `resource_type` to `"AWS::SecretsManager::Secret"` and SHALL populate `properties` with secret name, ARN, last rotated date, rotation enabled status, and description.
3. THE SecretsManagerCollector SHALL NOT invoke `secretsmanager.get_secret_value` or any API that returns the plaintext or ciphertext of a secret.
4. THE serialised ResourceEntry for a secret SHALL NOT contain any key or value resembling a credential, token, password, or secret value.
5. IF the SecretsManagerCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
6. THE SecretsManagerCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 13: Extended Collector — KMS Customer-Managed Keys

**User Story:** As an operator assessing an acquired account, I want to discover all customer-managed KMS keys so that the merge plan can identify encryption keys that may need key policy updates or cross-account grants.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE KmsCollector SHALL enumerate all KMS keys using `kms.list_keys` and retrieve metadata using `kms.describe_key`.
2. THE KmsCollector SHALL include only keys where `KeyManager` is `"CUSTOMER"` and SHALL exclude AWS-managed keys.
3. WHEN the KmsCollector records a key, THE collector SHALL set `resource_type` to `"AWS::KMS::Key"` and SHALL populate `properties` with key ID, ARN, key state, key usage, description, and creation date.
4. THE KmsCollector SHALL NOT invoke `kms.decrypt`, `kms.encrypt`, or any data-plane KMS API.
5. IF the KmsCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
6. THE KmsCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 14: Extended Collector — ECR Repositories

**User Story:** As an operator assessing an acquired account, I want to discover all ECR repositories so that the merge plan can identify container image assets that may need cross-account pull permissions or migration.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE EcrCollector SHALL enumerate all ECR repositories using `ecr.describe_repositories`.
2. WHEN the EcrCollector records a repository, THE collector SHALL set `resource_type` to `"AWS::ECR::Repository"` and SHALL populate `properties` with repository name, URI, image count (from `imageTagMutability` and repository metadata), and creation date.
3. IF the EcrCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
4. THE EcrCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 15: Extended Collector — Redshift Clusters

**User Story:** As an operator assessing an acquired account, I want to discover all Redshift clusters so that the merge plan can identify data warehouse workloads that may need network or IAM changes during integration.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE RedshiftCollector SHALL enumerate all Redshift clusters using `redshift.describe_clusters`.
2. WHEN the RedshiftCollector records a cluster, THE collector SHALL set `resource_type` to `"AWS::Redshift::Cluster"` and SHALL populate `properties` with cluster identifier, node type, number of nodes, database name, cluster status, VPC ID, and whether the cluster is encrypted.
3. IF the RedshiftCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
4. THE RedshiftCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 16: Extended Collector — OpenSearch Domains

**User Story:** As an operator assessing an acquired account, I want to discover all OpenSearch domains so that the merge plan can identify search and analytics workloads that may need VPC endpoint or access policy changes.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and the DiscoveryScanner processes a region, THE OpenSearchCollector SHALL enumerate all OpenSearch domains using `opensearch.list_domain_names` and retrieve details using `opensearch.describe_domains`.
2. WHEN the OpenSearchCollector records a domain, THE collector SHALL set `resource_type` to `"AWS::OpenSearchService::Domain"` and SHALL populate `properties` with domain name, ARN, engine version, instance type, instance count, VPC ID (if VPC-configured), and domain status.
3. IF the OpenSearchCollector receives an `AccessDenied` or throttling error, THEN THE collector SHALL emit a PartialDataWarning and SHALL continue.
4. THE OpenSearchCollector SHALL set `properties["_source"]` to `"extended"` on every ResourceEntry it emits.

### Requirement 17: Extended Resource Source Tagging

**User Story:** As a Module 4 (Merge Plan) consumer, I want to distinguish extended resources from core resources in the inventory so that I can annotate them as "present in acquired account — determine disposition during integration" rather than comparing against the parent baseline.

#### Acceptance Criteria

1. WHEN any Extended_Collector emits a ResourceEntry, THE collector SHALL set `properties["_source"]` to the string `"extended"`.
2. WHEN any Core_Collector emits a ResourceEntry, THE collector SHALL set `properties["_source"]` to the string `"core"`.
3. WHEN Module 4 processes a ResourceEntry with `properties["_source"] == "extended"`, THE Module_4_Merge_Plan SHALL annotate the resource as "present in acquired account — determine disposition during integration" and SHALL NOT compare the resource against the parent baseline.
4. THE `_source` property SHALL be present on every ResourceEntry in the serialised inventory JSON.

### Requirement 18: Markdown Report Extended Resources Section

**User Story:** As an operator delivering findings to the customer, I want the Markdown report to include a dedicated "Extended Resources" section when extended collectors run, so that extended resources are clearly separated from core findings.

#### Acceptance Criteria

1. WHEN `scan_profile` is `"full"` and extended resources are present, THE Renderer SHALL include an "Extended Resources" section in the Markdown report after the core resource sections.
2. THE "Extended Resources" section SHALL group resources by `resource_type` and show a count per type per region.
3. WHERE `scan_profile` is `"core"`, THE Renderer SHALL NOT include an "Extended Resources" section.
4. THE "Extended Resources" section SHALL include a note stating that these resources were not compared against the parent baseline.

### Requirement 19: Existing Tests Remain Unaffected

**User Story:** As a developer maintaining AcquireKit, I want the existing unit and integration tests to pass unchanged after extended collectors are added, so that core behaviour is demonstrably unmodified.

#### Acceptance Criteria

1. WHEN `scan_profile` is not specified (defaults to `"core"`), THE DiscoveryScanner SHALL produce output identical in structure and content to the output produced before extended collectors were added.
2. THE existing unit tests in `tests/unit/test_discovery.py` SHALL pass without modification after extended collectors are added.
3. THE existing integration tests SHALL pass without modification after extended collectors are added.
4. WHEN a `DiscoveryRequest` is constructed without a `scan_profile` field, THE model SHALL validate successfully with `scan_profile` defaulting to `"core"`.

### Requirement 20: Incremental Collector Implementation

**User Story:** As a development team, I want each extended collector to be independently implementable and deployable so that we can ship collectors incrementally without waiting for all 14 to be complete.

#### Acceptance Criteria

1. THE DiscoveryScanner SHALL maintain a registry of extended collectors that can be extended by adding new collector classes without modifying the scanner orchestration logic.
2. WHEN an extended collector is not yet implemented, THE DiscoveryScanner SHALL skip that collector slot and SHALL NOT emit a PartialDataWarning for a missing implementation.
3. WHEN a new extended collector class is added to the registry, THE DiscoveryScanner SHALL automatically include it in `full` profile scans without requiring changes to the orchestration code.
4. EACH extended collector SHALL be implementable in a single file addition or a single class addition to `acquirekit/agent/tools/discovery.py` without modifying existing collector classes.

### Requirement 21: Read-Only API Compliance for Extended Collectors

**User Story:** As the customer infrastructure team, I want absolute assurance that extended collectors invoke only read-only APIs, consistent with the read-only guarantees of the core discovery scan.

#### Acceptance Criteria

1. EACH Extended_Collector SHALL invoke only AWS APIs whose verb is in the Read-Only Verb Set (`Describe*`, `Get*`, `List*`, `Search*`, `Lookup*`).
2. THE SecretsManagerCollector SHALL NOT invoke `secretsmanager:GetSecretValue`, `secretsmanager:PutSecretValue`, or any API that returns or modifies secret content.
3. THE KmsCollector SHALL NOT invoke `kms:Decrypt`, `kms:Encrypt`, `kms:GenerateDataKey`, or any data-plane KMS operation.
4. EACH Extended_Collector SHALL operate correctly when the customer's `AcquireKitReadOnlyRole` carries an explicit `Deny` on every mutating action.

### Requirement 22: IAM Permissions Coverage for Extended Services

**User Story:** As the platform engineer deploying AcquireKit, I want the IAM role documentation to confirm that existing managed policies cover the read-only APIs needed by extended collectors, so that no IAM changes are required for customers who already deployed the role.

#### Acceptance Criteria

1. THE documentation SHALL confirm that the `SecurityAudit` and `ViewOnlyAccess` managed policies attached to `AcquireKitReadOnlyRole` provide the `Describe*`, `List*`, and `Get*` permissions required by all 14 extended collectors.
2. IF any extended collector requires a permission not covered by `SecurityAudit` or `ViewOnlyAccess`, THEN THE `acquired_role.yaml` template SHALL be updated with an additional inline policy statement granting only the specific read-only action needed.
3. THE `acquired_role.yaml` inline Deny policy SHALL continue to deny all mutating actions for the extended services (dynamodb:Create*, dynamodb:Delete*, elasticache:Create*, etc.).

## Cross-Reference: Extended Collectors → Module 1 Design Properties

| Module 1 Design Property | Relevant Extended Collector Requirements |
|--------------------------|------------------------------------------|
| Property 1 (Read-only invariant) | 21.1, 21.2, 21.3, 21.4 |
| Property 4 (Defensive scan completion) | 3.3, 4.4, 5.5, 6.4, 7.3, 8.3, 9.3, 10.3, 11.3, 12.5, 13.5, 14.3, 15.3, 16.3 |
| Property 6 (Schema round-trip) | 2.1, 2.2, 2.3, 2.4 |
| Property 8 (No secret leakage) | 12.3, 12.4, 13.4 |
