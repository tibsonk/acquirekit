# Requirements Document

## Introduction

Module 3 (Conflict Detection) is the second Phase 1 deliverable for AcquireKit. It consumes two `EnvironmentInventory` instances — one from the acquired account (produced by Module 1 Discovery) and one representing the parent company's baseline — and identifies infrastructure conflicts that would cause issues if the two AWS environments were integrated. The output is a typed `ConflictReport` Pydantic model rendered as both JSON and Markdown. Every detected conflict includes a severity rating and a recommended resolution so customer architects can triage and remediate efficiently.

Module 3 is strictly read-only: it operates entirely on in-memory inventory data and never calls any AWS APIs.

## Glossary

- **Conflict_Detector**: The top-level orchestrator class in `acquirekit/agent/tools/conflicts.py` that coordinates all conflict analyzers and produces the final `ConflictReport`.
- **CIDR_Analyzer**: The component responsible for detecting IPv4 CIDR block overlaps between acquired and parent VPC/subnet networks using the `ipaddress` stdlib.
- **Naming_Analyzer**: The component responsible for detecting naming collisions across IAM roles, S3 buckets, and Lambda functions between the two inventories.
- **IAM_Analyzer**: The component responsible for detecting IAM policy contradictions between acquired account IAM configuration and parent baseline standards.
- **SecurityGroup_Analyzer**: The component responsible for detecting security group rule conflicts that would create unintended access when VPCs are peered.
- **Quota_Analyzer**: The component responsible for detecting resource quota conflicts where combined resource counts would exceed AWS service quotas.
- **ConflictReport**: The Pydantic v2 output model defined in `acquirekit/outputs/schemas/conflict_schema.py` that carries all detected conflicts plus metadata.
- **Conflict_Entry**: A single conflict finding within the report, carrying type, severity, affected resources, description, and recommended resolution.
- **EnvironmentInventory**: The Pydantic v2 input model produced by Module 1 Discovery, carrying all resources, VPC summaries, IAM role summaries, and metadata for a single AWS account.
- **Parent_Baseline**: An `EnvironmentInventory` instance representing the parent company's existing AWS infrastructure, loaded from `acquirekit/baselines/` or produced by running Module 1 against the parent account.
- **Severity**: The shared enum (CRITICAL, HIGH, MEDIUM, LOW, INFO) used to rate each conflict's impact on integration.
- **Conflict_Type**: An enum categorizing conflicts: CIDR_OVERLAP, NAMING_COLLISION, IAM_CONTRADICTION, SECURITY_GROUP_OVERLAP, RESOURCE_QUOTA.
- **Report_Renderer**: The component that serializes the `ConflictReport` to JSON and renders it to Markdown via the Jinja2 template at `acquirekit/outputs/templates/conflict_template.md`.

## Requirements

### Requirement 1: Input Validation and Loading

**User Story:** As an operator running an M&A assessment, I want the conflict detector to validate both inventories before analysis, so that I get clear error messages if inputs are malformed rather than confusing downstream failures.

#### Acceptance Criteria

1. WHEN the Conflict_Detector receives an acquired EnvironmentInventory and a Parent_Baseline, THE Conflict_Detector SHALL validate that both conform to the `EnvironmentInventory` Pydantic schema before proceeding with analysis.
2. IF the acquired EnvironmentInventory fails Pydantic validation, THEN THE Conflict_Detector SHALL raise a descriptive error including the field path and validation message.
3. IF the Parent_Baseline fails Pydantic validation, THEN THE Conflict_Detector SHALL raise a descriptive error including the field path and validation message.
4. IF the acquired EnvironmentInventory contains an empty `vpcs` list, THEN THE Conflict_Detector SHALL proceed with analysis and produce a ConflictReport with zero CIDR_OVERLAP conflicts rather than raising an error.
5. IF the Parent_Baseline contains an empty `vpcs` list, THEN THE Conflict_Detector SHALL proceed with analysis and produce a ConflictReport with zero CIDR_OVERLAP conflicts rather than raising an error.
6. WHEN loading a Parent_Baseline from a JSON file path, THE Conflict_Detector SHALL parse the file and validate it as an EnvironmentInventory model.
7. IF the baseline JSON file does not exist or is unreadable, THEN THE Conflict_Detector SHALL raise a descriptive error including the file path and the OS-level error message.

### Requirement 2: CIDR Overlap Detection

**User Story:** As an operator planning network integration, I want the tool to identify all VPC and subnet CIDR blocks that would collide if the acquired and parent networks were connected, so that I can plan IP address re-numbering before peering.

#### Acceptance Criteria

1. WHEN comparing the acquired and parent inventories, THE CIDR_Analyzer SHALL check every combination of acquired VPC CIDR blocks (primary and additional) against every parent VPC CIDR block (primary and additional) for IPv4 overlap.
2. WHEN comparing the acquired and parent inventories, THE CIDR_Analyzer SHALL check every combination of acquired subnet CIDR blocks against every parent subnet CIDR block for IPv4 overlap.
3. WHEN two CIDR blocks overlap, THE CIDR_Analyzer SHALL create a Conflict_Entry with type CIDR_OVERLAP that identifies both the acquired and parent resource IDs, their respective CIDR blocks, and the overlapping address range.
4. WHEN a VPC-level CIDR overlap is detected, THE CIDR_Analyzer SHALL assign severity CRITICAL because VPC peering is impossible without re-addressing.
5. WHEN a subnet-level CIDR overlap is detected without a corresponding VPC-level overlap, THE CIDR_Analyzer SHALL assign severity HIGH.
6. WHEN an acquired VPC uses an identical CIDR block to a parent VPC, THE CIDR_Analyzer SHALL include in the recommended resolution that the acquired VPC requires full CIDR re-addressing before peering.
7. WHEN an acquired subnet overlaps with a parent subnet but the parent VPCs do not fully overlap, THE CIDR_Analyzer SHALL include in the recommended resolution that subnet-level re-addressing or VPC segmentation is required.
8. THE CIDR_Analyzer SHALL use Python's `ipaddress` stdlib module for all network overlap calculations.
9. IF a CIDR block string in either inventory is malformed, THEN THE CIDR_Analyzer SHALL log a warning, skip that CIDR block, and continue analysis of the remaining blocks.
10. FOR ALL pairs of EnvironmentInventory inputs, THE CIDR_Analyzer SHALL produce the same set of CIDR_OVERLAP conflicts regardless of which inventory is designated as acquired versus parent (symmetric detection).

### Requirement 3: Naming Collision Detection

**User Story:** As an operator planning account consolidation, I want the tool to identify resources with identical names across the acquired and parent accounts, so that I can plan renames or namespace prefixes before integration.

#### Acceptance Criteria

1. WHEN comparing the acquired and parent inventories, THE Naming_Analyzer SHALL detect IAM role name collisions by comparing all `role_name` values in `iam_roles` across both inventories.
2. WHEN comparing the acquired and parent inventories, THE Naming_Analyzer SHALL detect S3 bucket name collisions by comparing all S3 bucket resource IDs (bucket names) across both inventories.
3. WHEN comparing the acquired and parent inventories, THE Naming_Analyzer SHALL detect Lambda function name collisions by comparing all Lambda function resource IDs (function names) across both inventories.
4. WHEN a naming collision is detected for an IAM role, THE Naming_Analyzer SHALL create a Conflict_Entry with type NAMING_COLLISION and severity HIGH because IAM roles are globally unique within an account and must be resolved before account merger.
5. WHEN a naming collision is detected for an S3 bucket, THE Naming_Analyzer SHALL create a Conflict_Entry with type NAMING_COLLISION and severity CRITICAL because S3 bucket names are globally unique across all AWS accounts.
6. WHEN a naming collision is detected for a Lambda function in the same region, THE Naming_Analyzer SHALL create a Conflict_Entry with type NAMING_COLLISION and severity MEDIUM.
7. WHEN a naming collision is detected, THE Naming_Analyzer SHALL include both the acquired and parent resource ARNs (or resource IDs when ARNs are unavailable) in the Conflict_Entry.
8. WHEN a naming collision is detected, THE Naming_Analyzer SHALL include a recommended resolution suggesting a naming prefix convention (e.g., `acquired-<original-name>`) or namespace strategy.
9. THE Naming_Analyzer SHALL perform case-sensitive comparison for IAM role names and Lambda function names, and case-insensitive comparison for S3 bucket names.

### Requirement 4: IAM Contradiction Detection

**User Story:** As an operator assessing security posture compatibility, I want the tool to detect IAM configurations in the acquired account that contradict the parent company's IAM standards, so that I can plan remediation before granting cross-account trust.

#### Acceptance Criteria

1. WHEN comparing acquired IAM roles against the Parent_Baseline, THE IAM_Analyzer SHALL detect acquired roles whose trust policies allow principals from accounts outside both the acquired and parent account IDs.
2. WHEN an acquired role trusts an external (third-party) account, THE IAM_Analyzer SHALL create a Conflict_Entry with type IAM_CONTRADICTION and severity HIGH.
3. WHEN comparing acquired IAM roles against the Parent_Baseline, THE IAM_Analyzer SHALL detect acquired roles with overly permissive policies (attached managed policies containing `AdministratorAccess` or `PowerUserAccess` or policies with `"Effect": "Allow", "Action": "*", "Resource": "*"`).
4. WHEN an acquired role has overly permissive policies, THE IAM_Analyzer SHALL create a Conflict_Entry with type IAM_CONTRADICTION and severity HIGH with a recommended resolution to scope the role down to least-privilege.
5. WHEN an acquired role has a trust policy allowing `"Principal": "*"` (any principal), THE IAM_Analyzer SHALL create a Conflict_Entry with type IAM_CONTRADICTION and severity CRITICAL.
6. WHEN an IAM contradiction is detected, THE IAM_Analyzer SHALL include the role name, role ARN, and a description of the specific policy clause causing the contradiction in the Conflict_Entry.
7. IF an acquired role's trust policy cannot be parsed as valid JSON, THEN THE IAM_Analyzer SHALL log a warning, skip that role, and continue analysis.

### Requirement 5: Security Group Overlap Detection

**User Story:** As an operator planning VPC peering, I want the tool to identify security group rules that would conflict or create unintended network access when the acquired and parent VPCs are connected, so that I can tighten rules before enabling connectivity.

#### Acceptance Criteria

1. WHEN comparing security groups across acquired and parent inventories, THE SecurityGroup_Analyzer SHALL detect pairs of security groups where an acquired ingress rule allows traffic from a CIDR range that overlaps with a parent VPC CIDR block, and a corresponding parent security group has no matching ingress allowance for the acquired CIDR.
2. WHEN an acquired security group has an ingress rule allowing `0.0.0.0/0` (all IPv4 traffic) on any port, THE SecurityGroup_Analyzer SHALL create a Conflict_Entry with type SECURITY_GROUP_OVERLAP and severity HIGH because peering would expose the parent network to unrestricted inbound access.
3. WHEN an acquired security group has an ingress rule allowing `0.0.0.0/0` on sensitive ports (22, 3389, 3306, 5432, 1433, 27017, 6379), THE SecurityGroup_Analyzer SHALL create a Conflict_Entry with type SECURITY_GROUP_OVERLAP and severity CRITICAL.
4. WHEN a security group overlap is detected, THE SecurityGroup_Analyzer SHALL include the security group IDs, the conflicting rule details (protocol, port range, source CIDR), and the affected VPC IDs in the Conflict_Entry.
5. WHEN a security group overlap is detected, THE SecurityGroup_Analyzer SHALL include a recommended resolution to restrict the source CIDR to specific required ranges before peering.
6. THE SecurityGroup_Analyzer SHALL extract security group data from the `resources` list in each EnvironmentInventory by filtering for resource_type `AWS::EC2::SecurityGroup`.

### Requirement 6: Resource Quota Conflict Detection

**User Story:** As an operator planning resource consolidation, I want the tool to identify cases where combining resources from both accounts would exceed AWS service quotas, so that I can request quota increases before migration.

#### Acceptance Criteria

1. WHEN comparing resource counts across both inventories, THE Quota_Analyzer SHALL detect when the combined count of VPCs per region would exceed the default AWS quota of 5 VPCs per region.
2. WHEN comparing resource counts across both inventories, THE Quota_Analyzer SHALL detect when the combined count of Elastic IPs per region would exceed the default AWS quota of 5 EIPs per region.
3. WHEN comparing resource counts across both inventories, THE Quota_Analyzer SHALL detect when the combined count of IAM roles would exceed the default AWS quota of 1000 roles per account.
4. WHEN a resource quota conflict is detected, THE Quota_Analyzer SHALL create a Conflict_Entry with type RESOURCE_QUOTA and severity MEDIUM.
5. WHEN a resource quota conflict is detected, THE Quota_Analyzer SHALL include the resource type, current combined count, and the default quota limit in the Conflict_Entry.
6. WHEN a resource quota conflict is detected, THE Quota_Analyzer SHALL include a recommended resolution to request a service quota increase via AWS Service Quotas before migration.

### Requirement 7: ConflictReport Output Schema

**User Story:** As a downstream consumer (Module 4 Merge Plan), I want the ConflictReport to be a well-defined Pydantic model with consistent structure, so that I can reliably parse and reason over detected conflicts programmatically.

#### Acceptance Criteria

1. THE ConflictReport SHALL include a `schema_version` field with a string value of `"1.0"`.
2. THE ConflictReport SHALL include the acquired account's `account_id` (12-digit string) and the parent account's `account_id`.
3. THE ConflictReport SHALL include an `analysis_timestamp` field recording when the conflict detection ran (UTC datetime).
4. THE ConflictReport SHALL include a `conflicts` field containing a list of Conflict_Entry objects.
5. THE ConflictReport SHALL include a `summary` object containing `total_conflicts` (integer), `conflicts_by_type` (dict mapping Conflict_Type to count), and `conflicts_by_severity` (dict mapping Severity to count).
6. THE ConflictReport SHALL validate that `summary.total_conflicts` equals `len(conflicts)` via a Pydantic model_validator.
7. THE ConflictReport SHALL validate that `summary.conflicts_by_type` values sum to `total_conflicts` via a Pydantic model_validator.
8. THE ConflictReport SHALL validate that `summary.conflicts_by_severity` values sum to `total_conflicts` via a Pydantic model_validator.
9. WHEN a ConflictReport is serialized to JSON and then deserialized back to a ConflictReport, THE ConflictReport SHALL produce an equivalent object (round-trip property).
10. THE Conflict_Entry model SHALL include fields: `conflict_id` (unique string), `conflict_type` (Conflict_Type enum), `severity` (Severity enum), `title` (human-readable summary), `description` (detailed explanation), `acquired_resource_id` (string), `parent_resource_id` (string), `recommended_resolution` (string), and `metadata` (dict for type-specific data such as CIDR ranges or policy clauses).

### Requirement 8: Report Rendering

**User Story:** As an operator delivering findings to a customer, I want the conflict report rendered as both machine-readable JSON and human-readable Markdown, so that I can share it with both technical teams and leadership.

#### Acceptance Criteria

1. WHEN the Conflict_Detector completes analysis, THE Report_Renderer SHALL serialize the ConflictReport to JSON using `model_dump_json(indent=2)` and write it to the configured output path.
2. WHEN the Conflict_Detector completes analysis, THE Report_Renderer SHALL render the ConflictReport to Markdown using the Jinja2 template at `acquirekit/outputs/templates/conflict_template.md`.
3. THE Report_Renderer SHALL organize the Markdown report with conflicts grouped by type, then sorted by severity (CRITICAL first, INFO last) within each group.
4. THE Report_Renderer SHALL include an executive summary section in the Markdown report showing total conflict counts by type and severity.
5. THE Report_Renderer SHALL include the recommended resolution for each conflict in the Markdown report.
6. IF the ConflictReport contains zero conflicts, THEN THE Report_Renderer SHALL produce a Markdown report stating that no conflicts were detected and the environments appear compatible for integration.

### Requirement 9: Defensive Error Handling

**User Story:** As an operator running assessments against real customer data, I want the conflict detector to handle unexpected data gracefully, so that a single malformed resource never crashes the entire analysis.

#### Acceptance Criteria

1. IF a single conflict analyzer (CIDR_Analyzer, Naming_Analyzer, IAM_Analyzer, SecurityGroup_Analyzer, or Quota_Analyzer) raises an unhandled exception, THEN THE Conflict_Detector SHALL catch the exception, log the error with the analyzer name and exception details, and continue running the remaining analyzers.
2. IF a single resource within an inventory has malformed data that causes an analyzer to fail, THEN THE analyzer SHALL skip that resource, log a warning, and continue analyzing the remaining resources.
3. WHEN one or more analyzers fail, THE Conflict_Detector SHALL include an `analysis_warnings` list in the ConflictReport documenting which analyzers encountered errors and what data was skipped.
4. THE Conflict_Detector SHALL never call any AWS API — all analysis operates on the in-memory EnvironmentInventory models provided as input.
5. IF both input inventories are valid but contain no overlapping resource types (e.g., acquired has VPCs but parent has none), THEN THE Conflict_Detector SHALL produce a valid ConflictReport with zero conflicts for the inapplicable conflict types.

### Requirement 10: Conflict Severity Assignment

**User Story:** As an operator triaging integration issues, I want every conflict to carry a consistent severity rating based on objective criteria, so that I can prioritize remediation work correctly.

#### Acceptance Criteria

1. THE Conflict_Detector SHALL assign severity CRITICAL to conflicts that make integration technically impossible without remediation (VPC CIDR full overlap, S3 bucket name collision, wildcard principal in trust policy, open sensitive ports to 0.0.0.0/0).
2. THE Conflict_Detector SHALL assign severity HIGH to conflicts that require significant manual effort to resolve before integration can proceed safely (IAM role name collisions, external account trust, overly permissive policies, subnet CIDR overlaps, open ingress to 0.0.0.0/0 on non-sensitive ports).
3. THE Conflict_Detector SHALL assign severity MEDIUM to conflicts that should be resolved but do not block integration (Lambda function name collisions in the same region, resource quota near-limits).
4. THE Conflict_Detector SHALL assign severity LOW to conflicts that represent best-practice improvements but are not integration blockers.
5. THE Conflict_Detector SHALL assign severity INFO to informational findings that may be relevant for integration planning but require no action.
6. FOR ALL conflict entries in a ConflictReport, THE Conflict_Detector SHALL ensure that severity assignment is deterministic: the same pair of inventories always produces the same severity ratings.

### Requirement 11: Performance and Scalability

**User Story:** As an operator running the tool against enterprise accounts with thousands of resources, I want conflict detection to complete in a reasonable time, so that the overall assessment stays within the target of hours not weeks.

#### Acceptance Criteria

1. WHEN processing two inventories each containing up to 500 VPCs with 50 subnets each, THE CIDR_Analyzer SHALL complete analysis within 30 seconds on standard hardware.
2. WHEN processing two inventories each containing up to 5000 resources, THE Conflict_Detector SHALL complete full analysis (all conflict types) within 60 seconds on standard hardware.
3. THE Conflict_Detector SHALL not load the entire conflict analysis into memory more than once — it SHALL stream results from each analyzer into the final ConflictReport list.

### Requirement 12: ConflictReport Pretty Printer

**User Story:** As a developer debugging the conflict detection output, I want a pretty printer that formats ConflictReport objects back into valid JSON, so that I can inspect and compare reports.

#### Acceptance Criteria

1. THE Report_Renderer SHALL format ConflictReport objects to JSON using Pydantic's `model_dump_json(indent=2)` producing valid, re-parseable JSON.
2. FOR ALL valid ConflictReport objects, parsing the JSON output back into a ConflictReport (via `ConflictReport.model_validate_json(...)`) SHALL produce an object equivalent to the original (round-trip property).
3. THE Report_Renderer SHALL serialize Severity and Conflict_Type enum values as their string representations (e.g., `"CRITICAL"`, `"CIDR_OVERLAP"`).
4. THE Report_Renderer SHALL serialize datetime fields as ISO 8601 strings in UTC.
