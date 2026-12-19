# Requirements Document

## Introduction

Module 2 (Security Posture Assessment) evaluates the security posture of an acquired AWS account by comparing the discovered `EnvironmentInventory` against a security baseline and live AWS security service findings. The module produces a `SecurityScorecard` containing a flat list of `SecurityGap` entries across eight security dimensions. A deterministic local rule engine handles mechanical checks, while Claude Sonnet on Bedrock is invoked only for complex, nuanced findings requiring reasoning. The output feeds into Module 4 (Merge Plan Generation).

## Glossary

- **SecurityAssessor**: The top-level orchestrator component in `acquirekit/agent/tools/security.py` that coordinates baseline comparison, live finding retrieval, the local rule engine, and the Claude analyzer to produce the `SecurityScorecard`.
- **RuleEngine**: The deterministic local evaluation component that applies predefined security rules against `EnvironmentInventory` resources and produces `SecurityGap` entries for simple, mechanical checks.
- **ClaudeAnalyzer**: The component that invokes Claude Sonnet on Bedrock (`anthropic.claude-sonnet-4-20250514`) for complex findings requiring reasoning (trust policy contradictions, complex IAM chains, cross-service risk correlations).
- **SecurityScorecard**: The top-level Pydantic v2 output model of Module 2, containing metadata, the list of `SecurityGap` entries, and summary aggregates.
- **SecurityGap**: A single finding entry containing dimension, description, severity, current state, required state, remediation recommendation, and estimated effort hours.
- **SecurityBaseline**: A JSON file (`acquirekit/baselines/security_baseline.json`) defining expected security posture rules the acquired account is evaluated against.
- **EnvironmentInventory**: The typed Pydantic v2 output of Module 1 (Discovery), consumed as input by Module 2.
- **Severity**: The shared enum (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) imported from `inventory_schema.py`.
- **SessionManager**: The shared STS session helper (`acquirekit/agent/session.py`) used to obtain read-only credentials in the acquired account for Security Hub and GuardDuty API calls.
- **SecurityDimension**: One of the eight assessment categories: IAM, Encryption, Network, Logging, Tagging, Data Protection, Incident Response, Compliance.

## Requirements

### Requirement 1: Input Consumption

**User Story:** As an infrastructure engineer, I want Module 2 to consume the Module 1 inventory so that the security assessment is based on the discovered environment state.

#### Acceptance Criteria

1.1. WHEN the SecurityAssessor receives an `EnvironmentInventory` JSON path, THE SecurityAssessor SHALL deserialize the file into a validated `EnvironmentInventory` Pydantic model before proceeding with assessment.

1.2. WHEN the SecurityAssessor receives a `SecurityBaseline` JSON path, THE SecurityAssessor SHALL deserialize the file into an internal baseline representation and validate that all referenced dimensions are recognized.

1.3. IF the inventory file path is missing or unreadable, THEN THE SecurityAssessor SHALL exit with exit code 2 and log a descriptive error message.

1.4. IF the baseline file path is missing or unreadable, THEN THE SecurityAssessor SHALL exit with exit code 2 and log a descriptive error message.

1.5. IF the inventory JSON fails Pydantic validation, THEN THE SecurityAssessor SHALL exit with exit code 2 and log the validation errors.

### Requirement 2: Security Dimensions Coverage

**User Story:** As an integration engineer, I want the assessment to cover all critical security dimensions so that gaps in any area are surfaced.

#### Acceptance Criteria

2.1. THE RuleEngine SHALL evaluate resources across exactly eight security dimensions: IAM, Encryption, Network, Logging, Tagging, Data Protection, Incident Response, and Compliance.

2.2. WHEN evaluating the IAM dimension, THE RuleEngine SHALL detect overly permissive policies (wildcard actions or resources), missing MFA enforcement on IAM users, and credentials unused for more than 90 days.

2.3. WHEN evaluating the Encryption dimension, THE RuleEngine SHALL detect unencrypted EBS volumes, S3 buckets without default encryption, and RDS instances without storage encryption enabled.

2.4. WHEN evaluating the Network dimension, THE RuleEngine SHALL detect security groups with unrestricted ingress (0.0.0.0/0) on sensitive ports and public subnets without NAT gateway routing.

2.5. WHEN evaluating the Logging dimension, THE RuleEngine SHALL detect accounts where CloudTrail is not enabled and VPCs where Flow Logs are not configured.

2.6. WHEN evaluating the Tagging dimension, THE RuleEngine SHALL detect resources missing required cost-allocation tags as defined in the SecurityBaseline.

2.7. WHEN evaluating the Data Protection dimension, THE RuleEngine SHALL detect S3 buckets with public access enabled and bucket policies granting access to wildcard principals.

2.8. WHEN evaluating the Incident Response dimension, THE RuleEngine SHALL detect whether GuardDuty is enabled and whether Security Hub is active in the acquired account.

2.9. WHEN evaluating the Compliance dimension, THE RuleEngine SHALL detect whether AWS Config rules are recording and whether Trusted Advisor checks are accessible.

### Requirement 3: Local Rule Engine

**User Story:** As a developer, I want deterministic rules for simple checks so that assessment results are reproducible without AI invocation.

#### Acceptance Criteria

3.1. THE RuleEngine SHALL evaluate all simple and mechanical security checks without invoking any external AI service.

3.2. WHEN the RuleEngine detects a security gap, THE RuleEngine SHALL produce a `SecurityGap` entry with all required fields populated: dimension, finding description, severity, current_state, required_state, remediation recommendation, and estimated_effort_hours.

3.3. THE RuleEngine SHALL assign severity using deterministic rules defined in the SecurityBaseline (severity mapping per check type, not dependent on AI judgment).

3.4. WHEN the RuleEngine encounters an individual resource that raises an unexpected exception during evaluation, THE RuleEngine SHALL log the failure, skip that resource, and continue evaluating remaining resources.

3.5. THE RuleEngine SHALL produce findings in a deterministic order given the same input inventory and baseline.

### Requirement 4: Claude Analyzer for Complex Findings

**User Story:** As an integration engineer, I want AI-powered analysis for complex security patterns so that nuanced risks (trust policy contradictions, IAM chain analysis, cross-service correlations) are identified.

#### Acceptance Criteria

4.1. WHEN the SecurityAssessor identifies findings that require reasoning (trust policy contradictions, complex IAM permission chains, cross-service risk correlations), THE ClaudeAnalyzer SHALL invoke Claude Sonnet on Bedrock with model ID `anthropic.claude-sonnet-4-20250514`.

4.2. THE ClaudeAnalyzer SHALL send only the relevant subset of inventory data to Claude (not the entire inventory) to minimize token consumption.

4.3. WHEN Claude returns analysis results, THE ClaudeAnalyzer SHALL parse the response into one or more `SecurityGap` entries with all required fields populated.

4.4. IF the Bedrock invocation fails (timeout, throttling, service error), THEN THE ClaudeAnalyzer SHALL log the failure, mark the complex analysis as degraded in the scorecard warnings, and continue producing the scorecard with rule-engine findings only.

4.5. THE ClaudeAnalyzer SHALL enforce read-only semantics by including explicit instructions in the system prompt that prohibit any resource mutation recommendations that require write access to the acquired account.

4.6. WHEN the ClaudeAnalyzer invokes Bedrock, THE ClaudeAnalyzer SHALL use the `bedrock:InvokeModel` API through the SessionManager credentials.

### Requirement 5: Live AWS Security Findings

**User Story:** As an infrastructure engineer, I want the assessment to pull live findings from Security Hub and GuardDuty so that the scorecard reflects the current security posture beyond static baseline comparison.

#### Acceptance Criteria

5.1. WHEN the SecurityAssessor runs in hybrid mode, THE SecurityAssessor SHALL retrieve active findings from Security Hub in the acquired account using read-only API calls via the SessionManager.

5.2. WHEN the SecurityAssessor runs in hybrid mode, THE SecurityAssessor SHALL retrieve active findings from GuardDuty in the acquired account using read-only API calls via the SessionManager.

5.3. WHEN Security Hub findings are retrieved, THE SecurityAssessor SHALL map each finding to a `SecurityGap` entry with the appropriate dimension, severity, and remediation recommendation.

5.4. WHEN GuardDuty findings are retrieved, THE SecurityAssessor SHALL map each finding to a `SecurityGap` entry with severity derived from the GuardDuty finding severity value.

5.5. IF Security Hub is not enabled or returns an access-denied error, THEN THE SecurityAssessor SHALL log a warning, record a `SecurityGap` in the Incident Response dimension noting Security Hub is unavailable, and continue assessment with baseline and rule-engine findings only.

5.6. IF GuardDuty is not enabled or returns an access-denied error, THEN THE SecurityAssessor SHALL log a warning, record a `SecurityGap` in the Incident Response dimension noting GuardDuty is unavailable, and continue assessment with baseline and rule-engine findings only.

5.7. THE SecurityAssessor SHALL deduplicate findings where the same gap is detected by both the RuleEngine and the live security services, retaining the finding with the higher severity.

### Requirement 6: Output Schema

**User Story:** As a downstream consumer (Module 4), I want the SecurityScorecard to follow a strict typed schema so that merge plan generation can reliably parse it.

#### Acceptance Criteria

6.1. THE SecurityScorecard SHALL be defined as a Pydantic v2 model in `acquirekit/outputs/schemas/scorecard_schema.py`.

6.2. THE SecurityScorecard SHALL contain the following top-level fields: schema_version, account_id, assessment_timestamp, inventory_path, baseline_path, gaps (list of SecurityGap), summary, and warnings.

6.3. THE SecurityGap model SHALL contain the following fields: gap_id (unique deterministic identifier), dimension (one of the eight SecurityDimension values), finding (human-readable description), severity (reusing the shared Severity enum from `inventory_schema.py`), current_state, required_state, remediation (actionable recommendation), and estimated_effort_hours (positive float).

6.4. THE SecurityScorecard SHALL include a summary object with total_gaps count, gaps_by_dimension count mapping, and gaps_by_severity count mapping.

6.5. THE SecurityScorecard SHALL include a model_validator that enforces: summary.total_gaps equals the length of the gaps list, gaps_by_dimension values sum correctly, and gaps_by_severity values sum correctly.

6.6. THE SecurityScorecard SHALL use `ConfigDict(extra="forbid")` to reject unknown fields during deserialization.

6.7. THE SecurityScorecard SHALL reuse the shared `Severity` enum imported from `inventory_schema.py` rather than redefining severity levels.

6.8. WHEN the SecurityScorecard is serialized to JSON, THE SecurityScorecard SHALL serialize enum values as bare strings and timestamps as ISO 8601 UTC.

### Requirement 7: Output Rendering

**User Story:** As an integration engineer reviewing the assessment, I want a human-readable Markdown report so that findings are easy to review and share with stakeholders.

#### Acceptance Criteria

7.1. THE SecurityAssessor SHALL produce a JSON output file conforming to the `SecurityScorecard` schema.

7.2. THE SecurityAssessor SHALL produce a Markdown output file rendered from the Jinja2 template at `acquirekit/outputs/templates/scorecard_template.md`.

7.3. THE Markdown report SHALL include sections for: executive summary, findings grouped by dimension, findings grouped by severity, and a remediation priority list ordered by severity then estimated effort.

7.4. WHEN rendering the Markdown report, THE renderer SHALL use `model_dump(mode="json")` to ensure enum values render as bare strings and timestamps render as ISO 8601.

7.5. IF the output directory is not writable, THEN THE SecurityAssessor SHALL exit with exit code 3 and log a descriptive error message.

### Requirement 8: CLI Interface

**User Story:** As a developer, I want to invoke Module 2 standalone from the command line so that I can test and iterate without the full AgentCore harness.

#### Acceptance Criteria

8.1. THE SecurityAssessor SHALL be invocable via `python -m acquirekit.agent.tools.security` with the following required arguments: `--inventory` (path to EnvironmentInventory JSON) and `--baseline` (path to SecurityBaseline JSON).

8.2. THE SecurityAssessor SHALL accept the following optional arguments: `--output-dir` (output directory, defaults to `./outputs/`), `--live` (flag to enable hybrid mode with Security Hub and GuardDuty), and `--profile` (AWS profile name for live mode).

8.3. WHEN invoked in offline mode (without `--live`), THE SecurityAssessor SHALL produce findings using only the baseline comparison and the local rule engine without making any AWS API calls.

8.4. WHEN invoked with `--live`, THE SecurityAssessor SHALL use the SessionManager to assume the read-only role and retrieve live findings in addition to baseline and rule-engine findings.

8.5. THE SecurityAssessor SHALL use the following exit codes: 0 for successful completion, 2 for input errors (missing or malformed files), and 3 for output write errors.

### Requirement 9: Fault Tolerance

**User Story:** As an operator, I want the assessment to complete even when individual checks fail so that partial results are available.

#### Acceptance Criteria

9.1. WHEN a single security rule evaluation raises an exception for a specific resource, THE RuleEngine SHALL log the error with resource identifier and dimension, skip that resource, and continue evaluating remaining resources.

9.2. WHEN an entire dimension's evaluation fails (the dimension-level handler raises), THE SecurityAssessor SHALL log the failure, record a warning in the SecurityScorecard warnings list, and continue evaluating remaining dimensions.

9.3. THE SecurityScorecard warnings list SHALL contain one entry per degraded or skipped evaluation, including the dimension name, error description, and count of resources skipped.

9.4. IF all eight dimensions fail evaluation, THEN THE SecurityAssessor SHALL produce a SecurityScorecard with an empty gaps list and eight warning entries, and exit with code 0 (partial success with full degradation is still a completed run).

### Requirement 10: Read-Only Enforcement

**User Story:** As a customer, I want assurance that the security assessment makes no changes to the acquired account so that the assessment is safe to run.

#### Acceptance Criteria

10.1. THE SecurityAssessor SHALL use only read-only AWS API actions (Describe*, List*, Get*, BatchGet*) when accessing the acquired account.

10.2. THE SecurityAssessor SHALL obtain acquired-account credentials by assuming `AcquireKitReadOnlyRole` via the SessionManager, which enforces explicit Deny on all mutating actions.

10.3. THE ClaudeAnalyzer system prompt SHALL include explicit instructions that the assessment is read-only and no mutation actions are to be recommended for immediate execution against the acquired account.

### Requirement 11: Performance

**User Story:** As an integration engineer, I want the assessment to complete in a reasonable timeframe so that results are available within the assessment session.

#### Acceptance Criteria

11.1. WHEN evaluating an inventory with up to 5000 resources, THE RuleEngine SHALL complete all eight dimensions within 120 seconds on a standard compute instance.

11.2. WHEN invoking Claude for complex analysis, THE ClaudeAnalyzer SHALL set a per-invocation timeout of 60 seconds and abort the invocation if exceeded.

### Requirement 12: SecurityGap Completeness

**User Story:** As an integration engineer reviewing findings, I want every gap to include actionable remediation guidance and effort estimates so that integration planning is informed.

#### Acceptance Criteria

12.1. THE SecurityGap entry SHALL include a remediation field containing a specific, actionable recommendation (not generic advice).

12.2. THE SecurityGap entry SHALL include an estimated_effort_hours field with a positive float value representing the estimated person-hours to remediate.

12.3. THE SecurityGap entry SHALL include current_state describing what the assessment found and required_state describing what the baseline or best practice expects.

12.4. WHEN producing a SecurityGap entry, THE RuleEngine SHALL generate a deterministic gap_id derived from the dimension, resource identifier, and check type so that the same gap produces the same ID across repeated runs.
