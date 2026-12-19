# Requirements Document

## Introduction

Module 1 (Discovery) is the foundation of AcquireKit's Phase 1 MVP. It performs a strictly read-only inventory scan of an acquired AWS account through a customer-deployed cross-account IAM role, enumerates resources across every enabled region, and emits a single typed `EnvironmentInventory` artifact in two formats: a JSON document (the machine contract consumed by Modules 2, 3, and 4) and a Jinja2-rendered Markdown report (the human deliverable for the operator and the customer).

The module is dual-invocable: it runs as an AgentCore Gateway Lambda target (`lambda_handler`) and as a standalone CLI (`python -m acquirekit.agent.tools.discovery`). Both entry points share the same `DiscoveryScanner` core.

The module is defensive by construction. Per-resource failures (permission denials, throttling, regional unavailability, malformed responses) are captured as `PartialDataWarning` entries and the scan continues. The only fatal errors are an inability to assume the cross-account role, an inability to enumerate enabled regions, and an inability to write the output files.

This document defines the requirements that the implementation in `acquirekit/agent/tools/discovery.py`, `acquirekit/agent/session.py`, and `acquirekit/outputs/` must satisfy. The audience is the engineers building and reviewing the module and the operator / PM stakeholders validating scope. The acceptance criteria below back the nine correctness properties enumerated in `design.md`; the cross-reference table at the end of this document maps each design property to the requirements that establish it.

## Glossary

- **Acquired Account**: The AWS account belonging to the company being acquired. Module 1 reads from this account through a cross-account role. It is the target of every `Describe*`, `Get*`, `List*`, `Search`, and `Lookup*` API call.
- **Parent Account**: The AWS account in which AcquireKit's AgentCore Runtime, Gateway and Lambda functions run. The Discovery and Tracker Lambda roles perform `sts:AssumeRole`.
- **AcquireKitReadOnlyRole**: The IAM role deployed by the customer in the Acquired Account via CloudFormation. Trust policy requires the Parent Account principal and an `ExternalId`. Permissions are `SecurityAudit` + `ViewOnlyAccess` managed policies plus an explicit `Deny` on mutating actions.
- **ExternalId**: The shared secret string passed in `sts:AssumeRole` to satisfy the trust policy of `AcquireKitReadOnlyRole`. It is the confused-deputy mitigation specified by the trust policy.
- **DiscoveryRequest**: The Pydantic-validated input to a scan. Fields: `target_account_id`, `role_arn`, `external_id`, `regions` (optional), `output_dir`, `include_cost_data`, `cost_lookback_months`.
- **DiscoveryResult**: The Pydantic-validated output of a scan. Wraps the `EnvironmentInventory` together with the JSON path, Markdown path, duration, and a human-readable warning summary.
- **DiscoveryScanner**: The orchestrator class. Drives the `SessionManager`, enumerates regions, fans out per-region and global collectors, aggregates results, and hands off to the `Renderer`. Defined in `acquirekit/agent/tools/discovery.py`.
- **SessionManager**: The single component that owns `sts:AssumeRole`, ExternalId handling, session expiry, and `boto3.client` factory. Defined in `acquirekit/agent/session.py`.
- **RegionalCollector**: A protocol-typed collector class scoped to one AWS service in one region. Returns `(list[ResourceEntry], list[PartialDataWarning])`.
- **GlobalCollector**: A protocol-typed collector class scoped to one AWS service with global scope (IAM, S3 bucket listing, Cost Explorer, Cross-Account References).
- **ResourceCollector**: The umbrella term that covers both `RegionalCollector` and `GlobalCollector`.
- **Renderer**: The `InventoryRenderer` class that serializes `EnvironmentInventory` to JSON and renders the Markdown report via Jinja2. Defined in `acquirekit/outputs/`.
- **EnvironmentInventory**: The top-level Pydantic v2 model produced by Module 1. The contract consumed by Modules 2, 3, and 4. Includes `account_id`, `scan_timestamp`, `regions_scanned`, `regions_skipped`, `resources`, `vpcs`, `iam_roles`, `cost_summary`, `cross_account_references`, `warnings`, and `scan_duration_seconds`.
- **ResourceEntry**: A Pydantic model representing one AWS resource. Fields: `resource_type` (e.g., `AWS::EC2::Instance`), `resource_id`, `arn`, `region`, `tags`, `properties`.
- **VpcSummary**: A Pydantic model summarizing one VPC including subnets, NAT gateways, peering connections, and CIDR blocks. Used heavily by Module 3.
- **IamRoleSummary**: A Pydantic model summarizing one IAM role including trust policy, attached policies, and last-used metadata.
- **CostSummary**: A Pydantic model containing monthly Cost Explorer entries for the requested lookback window.
- **CrossAccountReference**: A Pydantic model recording a single foreign-account principal found in either an S3 bucket policy or an IAM role trust policy.
- **PartialDataWarning**: A Pydantic model recording one collector or per-resource failure with `service`, `region`, optional `resource_id`, optional `error_code`, and `message`.
- **Read-Only Verb Set**: The set of AWS API verb prefixes that Module 1 is permitted to invoke: `Describe*`, `Get*`, `List*`, `Search`, `Lookup*`, plus `sts:AssumeRole` and `sts:GetCallerIdentity`.
- **Amazon Bedrock AgentCore**: The managed agent platform that hosts the AcquireKit agent (Runtime) and exposes its tools (Gateway). The agent invokes Module 1 through the Gateway target `discovery` with tool `run_discovery`.
- **CLI**: The standalone command-line entry point invoked as `python -m acquirekit.agent.tools.discovery`.

## Requirements

### Requirement 1: Establish a Cross-Account Read-Only Session

**User Story:** As an integration engineer operating AcquireKit, I want the module to authenticate into the Acquired Account using `sts:AssumeRole` with an ExternalId, so that I can perform an inventory scan without holding long-lived credentials and while satisfying the customer's confused-deputy mitigation.

#### Acceptance Criteria

1. WHEN `DiscoveryScanner.run` is invoked with a valid `DiscoveryRequest`, THE SessionManager SHALL call `sts:AssumeRole` with the request's `role_arn`, `external_id`, and `DurationSeconds=3600`.
2. THE SessionManager SHALL be the only component in Module 1 that invokes `sts:AssumeRole`.
3. WHEN any component requires a `boto3` client for an AWS service, THE SessionManager SHALL produce that client using the credentials returned by the most recent successful `AssumeRole` call.
4. WHEN the current STS credentials are within 300 seconds of expiry, THE SessionManager SHALL perform a fresh `sts:AssumeRole` call before producing the next client.
5. WHEN a component receives a `ClientError` with code `ExpiredToken` or `InvalidClientTokenId`, THE SessionManager SHALL re-assume the role and the calling component SHALL retry the failed call exactly once.
6. THE SessionManager SHALL configure every produced `boto3` client with `Config(retries={"mode": "standard", "max_attempts": 5})`.
7. IF `external_id` in the `DiscoveryRequest` is the empty string or whitespace-only, THEN THE DiscoveryScanner SHALL raise a Pydantic `ValidationError` before any AWS API call is made.
8. IF `sts:AssumeRole` fails with `AccessDenied`, `InvalidParameterValue`, or any other `ClientError`, THEN THE DiscoveryScanner SHALL raise `STSAssumeRoleError` and SHALL NOT proceed with region enumeration or any collector.
9. THE SessionManager SHALL NOT include the value of `external_id`, `aws_session_token`, or `aws_secret_access_key` in any log message at or above DEBUG level.

### Requirement 2: Enumerate Enabled Regions of the Acquired Account

**User Story:** As an integration engineer, I want the scan to cover every region the Acquired Account has enabled, so that the resulting inventory is complete and Module 3 conflict detection does not miss workloads.

#### Acceptance Criteria

1. WHEN `DiscoveryRequest.regions` is `None`, THE DiscoveryScanner SHALL call `account.list_regions` with filter `RegionOptStatusContains=["ENABLED", "ENABLED_BY_DEFAULT"]` to obtain the region list.
2. IF `account.list_regions` raises a `ClientError`, THEN THE DiscoveryScanner SHALL fall back to `ec2.describe_regions(AllRegions=False)`.
3. IF both `account.list_regions` and `ec2.describe_regions(AllRegions=False)` fail, THEN THE DiscoveryScanner SHALL raise `RegionEnumerationError` and SHALL NOT proceed with any collector.
4. WHEN `DiscoveryRequest.regions` is a non-empty list, THE DiscoveryScanner SHALL use the supplied list verbatim and SHALL NOT call any region-enumeration API.
5. WHEN region enumeration completes, THE DiscoveryScanner SHALL ensure that every region in the resolved list appears in either `EnvironmentInventory.regions_scanned` or `EnvironmentInventory.regions_skipped` after the scan.
6. THE DiscoveryScanner SHALL ensure `EnvironmentInventory.regions_scanned` and `EnvironmentInventory.regions_skipped` are disjoint sets.

### Requirement 3: Collect Resources from Every Targeted AWS Service

**User Story:** As a downstream consumer of the EnvironmentInventory contract (Modules 2, 3, and 4), I want the discovery scan to enumerate the full set of services AcquireKit depends on, so that I can rely on the inventory as a complete picture of the Acquired Account.

#### Acceptance Criteria

1. WHEN the DiscoveryScanner processes a region, THE DiscoveryScanner SHALL invoke each of the regional collectors `Ec2InstanceCollector`, `VpcCollector`, `SecurityGroupCollector`, `RdsCollector`, `LambdaCollector`, `EcsCollector`, `EksCollector`, `CloudFormationCollector`, `ConfigCollector`, and `ResourceExplorerCollector` exactly once for that region.
2. WHEN the DiscoveryScanner finishes the per-region loop, THE DiscoveryScanner SHALL invoke each of the global collectors `IamCollector`, `S3BucketCollector`, and `CrossAccountReferenceCollector` exactly once.
3. WHERE `DiscoveryRequest.include_cost_data` is true, THE DiscoveryScanner SHALL invoke `CostExplorerCollector` exactly once with `Granularity=MONTHLY` and a time period covering `DiscoveryRequest.cost_lookback_months` months.
4. WHERE `DiscoveryRequest.include_cost_data` is false, THE DiscoveryScanner SHALL NOT invoke `CostExplorerCollector` and SHALL set `EnvironmentInventory.cost_summary` to `None`.
5. WHEN any collector iterates a paginated AWS API, THE collector SHALL use the `boto3` paginator pattern and SHALL include resources from every page in its returned `list[ResourceEntry]`.
6. WHEN a `RegionalCollector` returns its results, THE collector SHALL ensure that every `ResourceEntry` it returns has `region` equal to the region passed to `collect`.
7. WHEN the `S3BucketCollector` records a bucket, THE collector SHALL set `ResourceEntry.region` to the bucket's actual location, normalising a `LocationConstraint` of `None` or empty string to `"us-east-1"`.
8. WHEN the `IamCollector` records an IAM role, THE collector SHALL populate an `IamRoleSummary` with the trust policy, attached managed policies, inline policy names, and last-used metadata, and SHALL append that summary to `EnvironmentInventory.iam_roles`.
9. WHEN the `VpcCollector` records a VPC, THE collector SHALL populate a `VpcSummary` including subnets, NAT gateway ids, peering connection ids, and CIDR blocks, and SHALL append that summary to `EnvironmentInventory.vpcs`.

### Requirement 4: Detect and Record Cross-Account References

**User Story:** As a Module 3 (Conflict Detection) consumer, I want every foreign-account principal found in the Acquired Account's IAM trust policies and S3 bucket policies to appear in the inventory, so that I can flag pre-existing cross-account trust relationships during merge planning.

#### Acceptance Criteria

1. WHEN the `CrossAccountReferenceCollector` runs, THE collector SHALL inspect every IAM role trust policy collected by the `IamCollector` and emit one `CrossAccountReference` for each principal whose account ID differs from `EnvironmentInventory.account_id`.
2. WHEN the `CrossAccountReferenceCollector` runs, THE collector SHALL inspect every S3 bucket policy collected by the `S3BucketCollector` and emit one `CrossAccountReference` for each principal whose account ID differs from `EnvironmentInventory.account_id`.
3. WHEN the collector emits a `CrossAccountReference`, THE collector SHALL set `relationship` to one of `"iam_trust_principal"` or `"s3_bucket_policy_principal"` and SHALL set `foreign_account_id` to the 12-digit foreign account ID.
4. WHERE the `IamCollector` failed to collect a given role's trust policy, THE `CrossAccountReferenceCollector` SHALL skip that role without raising and SHALL NOT emit a duplicate warning.

### Requirement 5: Survive Per-Resource Failures Without Aborting the Scan

**User Story:** As an integration engineer running an assessment against an unfamiliar Acquired Account, I want the scan to continue when a single resource, region, or service fails, so that I receive a partial inventory plus diagnostic warnings rather than no inventory at all.

#### Acceptance Criteria

1. WHEN any collector receives a `ClientError` with code `AccessDenied`, `UnauthorizedOperation`, or `OptInRequired`, THE collector SHALL append one `PartialDataWarning` with the service name, region, and error code, and SHALL continue processing the next resource, page, or service.
2. WHEN any collector receives a `ClientError` with code `ThrottlingException`, `RequestLimitExceeded`, or `TooManyRequestsException`, THE collector SHALL allow the configured `boto3` standard retry strategy to handle the call.
3. IF the configured `boto3` retry strategy exhausts its attempts on a throttled call, THEN THE collector SHALL convert the final failure into one `PartialDataWarning` and SHALL continue.
4. WHEN any collector receives an `EndpointConnectionError` for a region, THE collector SHALL append one `PartialDataWarning` with message `"service not available in region"` and SHALL continue.
5. WHEN any collector raises an unexpected exception while normalising a single resource, THE collector SHALL catch the exception, append one `PartialDataWarning` with the offending `resource_id` if known, and SHALL continue with the next resource.
6. WHEN region-level processing of a region raises an exception that escapes a collector, THE DiscoveryScanner SHALL append one `PartialDataWarning` with `service="*"` and the region name, SHALL append the region to `regions_skipped`, and SHALL proceed to the next region.
7. THE DiscoveryScanner SHALL raise an exception only in response to: a failure of `sts:AssumeRole` (per Requirement 1.8), a failure of region enumeration (per Requirement 2.3), or a failure to write the JSON or Markdown output (per Requirement 7.6).
8. WHEN the assumed role has zero read permissions on every service, THE DiscoveryScanner SHALL still produce a valid `EnvironmentInventory` with `total_resources == 0`, populated `warnings`, and SHALL NOT raise.

### Requirement 6: Enforce Read-Only API Behaviour End-to-End

**User Story:** As the customer infrastructure team granting AcquireKit access to our AWS account, I want absolute assurance that the module never invokes a mutating API, so that we can approve the cross-account role with confidence and satisfy our internal change-control policies.

#### Acceptance Criteria

1. THE DiscoveryScanner SHALL invoke only AWS APIs whose verb is in the Read-Only Verb Set, plus `sts:AssumeRole` and `sts:GetCallerIdentity`.
2. THE ResourceCollector classes SHALL NOT invoke any API whose verb prefix is `Create`, `Update`, `Put`, `Delete`, `Run`, `Start`, `Stop`, `Terminate`, `Modify`, `Attach`, `Detach`, `Associate`, `Disassociate`, `Tag`, `Untag`, `Reboot`, `Reset`, or `Restore`.
3. WHEN the DiscoveryScanner completes a scan, THE DiscoveryScanner SHALL NOT have produced any side effect in the Acquired Account other than CloudTrail log entries from read-only API calls.
4. THE Module SHALL operate correctly when the customer's `AcquireKitReadOnlyRole` carries an explicit `Deny` on every mutating action.

### Requirement 7: Produce a Typed JSON Output Conforming to EnvironmentInventory

**User Story:** As a Module 2, 3, or 4 consumer, I want the discovery output to be a JSON document that round-trips through the `EnvironmentInventory` Pydantic v2 schema without information loss, so that I can rely on a stable typed contract across module boundaries.

#### Acceptance Criteria

1. WHEN the scan finishes, THE Renderer SHALL serialise the populated `EnvironmentInventory` to JSON via `EnvironmentInventory.model_dump_json(indent=2)` and write it to `<output_dir>/inventory.json`.
2. THE EnvironmentInventory SHALL set `schema_version` to `"1.0"`.
3. THE EnvironmentInventory SHALL set `account_id` to a 12-digit string equal to the account ID embedded in `DiscoveryRequest.role_arn`.
4. THE EnvironmentInventory SHALL set `total_resources` equal to `len(resources)` and SHALL set `resources_by_type[t]` equal to the count of resources whose `resource_type == t`, for every key `t`.
5. THE EnvironmentInventory SHALL set `scan_duration_seconds` to the wall-clock duration of the scan in seconds.
6. IF the JSON file cannot be written to `DiscoveryRequest.output_dir` (read-only filesystem, disk full, missing directory), THEN THE DiscoveryScanner SHALL raise `OutputWriteError` after the scan has completed in memory, with the populated `EnvironmentInventory` attached to the exception.
7. WHEN `EnvironmentInventory.model_dump_json()` is parsed back via `EnvironmentInventory.model_validate_json(...)`, THE resulting model SHALL compare equal to the original.
8. THE EnvironmentInventory model SHALL declare `model_config = ConfigDict(extra="forbid")` so that unknown fields are rejected at validation time.

### Requirement 8: Render a Human-Readable Markdown Report via Jinja2

**User Story:** As an integration engineer delivering findings to the customer, I want the inventory rendered into a Markdown report alongside the JSON, so that I can hand the customer a readable document without writing it by hand.

#### Acceptance Criteria

1. WHEN the JSON output has been written, THE Renderer SHALL render `acquirekit/outputs/templates/inventory_template.md` with the populated `EnvironmentInventory` using Jinja2 and write the result to `<output_dir>/inventory.md`.
2. THE rendered Markdown SHALL include a title containing the `account_id` and the `scan_timestamp`.
3. THE rendered Markdown SHALL include a summary section listing `total_resources`, `resources_by_type`, and the regions covered.
4. THE rendered Markdown SHALL include a per-region resource breakdown.
5. THE rendered Markdown SHALL include a "VPCs and CIDR blocks" section enumerating every entry in `EnvironmentInventory.vpcs`.
6. THE rendered Markdown SHALL include an "IAM roles" section enumerating every entry in `EnvironmentInventory.iam_roles`.
7. WHERE `EnvironmentInventory.cost_summary` is not `None`, THE rendered Markdown SHALL include a cost summary section showing monthly entries and the lookback window.
8. THE rendered Markdown SHALL include a "Cross-Account References" section enumerating every entry in `EnvironmentInventory.cross_account_references`.
9. WHERE `EnvironmentInventory.warnings` is non-empty, THE rendered Markdown SHALL include a "Partial Data Warnings" section listing every warning with its service, region, and message.
10. IF the Markdown file cannot be written to `DiscoveryRequest.output_dir`, THEN THE DiscoveryScanner SHALL raise `OutputWriteError` (per Requirement 7.6).

### Requirement 9: Support Dual Invocation as an AgentCore Gateway Lambda Target and Standalone CLI

**User Story:** As the AgentCore agent and as an operator running the tool locally, I want to invoke the same discovery scanner through two entry points — a Gateway Lambda target and a Python CLI — so that the agent and an operator can both produce identical inventories.

#### Acceptance Criteria

1. THE Module SHALL expose a Lambda entry point named `lambda_handler` in `acquirekit/agent/tools/discovery.py` that the AgentCore Gateway target `discovery` invokes as the tool `run_discovery`.
2. WHEN `lambda_handler` is invoked, THE handler SHALL parse the flat event (the tool arguments) into a `DiscoveryRequest` containing `target_account_id`, `role_arn`, an `external_id` read from Secrets Manager by `account_alias`, optional `regions`, and `output_dir` defaulting to `/tmp/outputs`.
3. THE Module SHALL expose a CLI entry point invokable as `python -m acquirekit.agent.tools.discovery` accepting the arguments `--target-account`, `--role-arn`, `--external-id`, optional `--regions`, `--output-dir` defaulting to `./outputs`, and `--no-cost`.
4. THE Lambda handler and the CLI entry point SHALL both build a `DiscoveryRequest`, instantiate a `DiscoveryScanner`, and call `DiscoveryScanner.run` with that request.
5. WHEN `lambda_handler` returns, THE return value SHALL be a JSON-serialisable dict (the Gateway passes it on as the tool result) containing `account_id`, `total_resources`, `regions_scanned`, `warning_count`, `json_path`, and `markdown_path`.
6. WHEN the CLI entry point completes successfully, THE CLI SHALL print the `json_path`, the `markdown_path`, the resource count, and the warning count to standard output, and SHALL exit with status code 0.

### Requirement 10: Maintain Account-ID Consistency End-to-End

**User Story:** As a Module 2, 3, or 4 consumer, I want the `account_id` recorded in the inventory to be the same account that AcquireKit actually scanned, so that I can correlate findings across modules without ambiguity.

#### Acceptance Criteria

1. WHEN the DiscoveryScanner validates a `DiscoveryRequest`, THE DiscoveryScanner SHALL verify that the 12-digit account ID embedded in `role_arn` equals `target_account_id`.
2. IF the account ID embedded in `role_arn` does not equal `target_account_id`, THEN THE DiscoveryScanner SHALL raise a Pydantic `ValidationError` before any AWS API call is made.
3. WHEN the SessionManager finishes a successful `sts:AssumeRole`, THE SessionManager SHALL call `sts:GetCallerIdentity` and SHALL expose the returned account ID via `SessionManager.account_id`.
4. THE DiscoveryScanner SHALL set `EnvironmentInventory.account_id` equal to `SessionManager.account_id`.
5. THE EnvironmentInventory `account_id` field SHALL match the regular expression `^\d{12}$`.

### Requirement 11: Prevent Credential and Secret Leakage in Outputs and Logs

**User Story:** As the customer security team and as the AcquireKit operator, I want the inventory artifacts and logs to contain no AWS credentials or shared secrets, so that the artifacts can be stored and shared without creating a credential-exposure incident.

#### Acceptance Criteria

1. THE serialised `EnvironmentInventory` JSON SHALL NOT contain any of the strings `aws_session_token`, `aws_secret_access_key`, or `aws_access_key_id` as a key or as a substring of any value.
2. THE serialised `EnvironmentInventory` JSON SHALL NOT contain the value of `DiscoveryRequest.external_id`.
3. THE rendered Markdown report SHALL NOT contain the value of `DiscoveryRequest.external_id`, `aws_session_token`, or `aws_secret_access_key`.
4. THE Module's structured logger SHALL NOT emit the values of `external_id`, `aws_session_token`, or `aws_secret_access_key` at level INFO or above.
5. WHERE the structured logger is configured at level DEBUG, THE Module SHALL still redact `external_id`, `aws_session_token`, and `aws_secret_access_key` from log records.

### Requirement 12: Operate Within the Lambda Execution Envelope

**User Story:** As the platform engineer deploying AcquireKit, I want Module 1 to fit within the Lambda timeout and memory limits used for AgentCore Gateway Lambda targets, so that the agent can complete a discovery without hitting infrastructure limits during the MVP.

#### Acceptance Criteria

1. THE Lambda function backing the Gateway target SHALL be configured with timeout 900 seconds and memory 1024 MB.
2. THE DiscoveryScanner SHALL execute regional collectors sequentially in the MVP and SHALL NOT introduce concurrent execution that would change the API call rate profile.
3. WHERE the input payload sets `include_cost_data=true`, THE CostExplorerCollector SHALL issue exactly one `ce.get_cost_and_usage` call covering the full lookback window.
4. WHEN the Lambda execution completes, THE LambdaHandler SHALL write the JSON and Markdown artifacts under `/tmp/outputs` so they remain within the writable Lambda filesystem.

## Cross-Reference: Design Correctness Properties → Requirements

The following table maps each correctness property in `design.md` to the acceptance criteria in this document that establish it. Use these references when adding "Validates: Requirements X.Y" annotations to the `Correctness Properties` section of `design.md`.

| Design Property | Title | Validating Acceptance Criteria |
|-----------------|-------|--------------------------------|
| Property 1 | Read-only invariant | 6.1, 6.2, 6.3, 6.4 |
| Property 2 | Aggregate consistency | 7.4 |
| Property 3 | Region partition | 2.5, 2.6 |
| Property 4 | Defensive scan completion | 5.1, 5.5, 5.6, 5.7, 5.8 |
| Property 5 | ExternalId enforcement | 1.7, 1.8 |
| Property 6 | Schema round-trip | 7.7, 7.8 |
| Property 7 | Account-id consistency | 10.1, 10.2, 10.3, 10.4, 10.5 |
| Property 8 | No secret leakage | 1.9, 11.1, 11.2, 11.3, 11.4, 11.5 |
| Property 9 | Multi-region completeness | 2.1, 2.4, 2.5 |
