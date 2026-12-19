# Implementation Plan: Module 2 — Security Posture Assessment

## Overview

This plan builds Module 2 (Security Posture Assessment) bottom-up following the same proven
pattern as Module 3 (Conflict Detection): schema first → baseline model → helpers → rule engine →
Claude analyzer → live findings collector → deduplicator → orchestrator → renderer → CLI → tests.

The `SecurityScorecard` schema is the contract consumed by Module 4 (Merge Plan), so it comes
first. Then the `SecurityBaseline` Pydantic model. Then the helper functions (`generate_gap_id`,
severity ranking). Then the `RuleEngine` (8 dimensions, deterministic, offline). Then the
`ClaudeAnalyzer` (Bedrock integration with graceful degradation). Then the `LiveFindingsCollector`
(Security Hub + GuardDuty, optional). Then the `Deduplicator`. Then the `SecurityAssessor`
orchestrator. Then the `ScorecardRenderer` (JSON + Jinja2 Markdown). Finally the CLI entry point
and tests.

All implementation is in Python 3.11+ with Pydantic v2, per the design and `tech.md`.

- Module: `acquirekit/agent/tools/security.py`
- Schema: `acquirekit/outputs/schemas/scorecard_schema.py`
- Baseline: `acquirekit/baselines/security_baseline.json`
- Template: `acquirekit/outputs/templates/scorecard_template.md`
- Tests: `tests/unit/test_security.py`

## Tasks

- [x] 1. Define the `SecurityScorecard` output schema
  - [x] 1.1 Implement the schema models in `acquirekit/outputs/schemas/scorecard_schema.py`
    - Add the `SecurityDimension` enum (IAM, Encryption, Network, Logging, Tagging, DataProtection, IncidentResponse, Compliance), inheriting from `str, Enum`
    - Import and reuse the shared `Severity` enum from `inventory_schema` (do NOT redefine it)
    - Implement `SecurityGap` with fields: `gap_id`, `dimension`, `finding`, `severity`, `current_state`, `required_state`, `remediation`, `estimated_effort_hours`, `resource_id`, `metadata` (all with `extra="forbid"`)
    - Implement `ScorecardSummary` (`total_gaps`, `gaps_by_dimension`, `gaps_by_severity`) and `ScorecardWarning` (`dimension`, `message`, `resources_skipped`)
    - Implement `SecurityScorecard` with `schema_version="1.0"`, 12-digit `account_id` pattern, `assessment_timestamp`, `inventory_path`, `baseline_path`, `gaps`, `summary`, `warnings`
    - Add the `model_validator(mode="after")` enforcing: total_gaps == len(gaps), per-dimension sums match actuals, per-severity sums match actuals, and all gap_id values are unique
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8_

  - [x]* 1.2 Write property test for SecurityScorecard serialization round-trip
    - **Property 11: Serialization Round-Trip**
    - **Validates: Requirements 6.8, 7.1**
    - Generate valid `SecurityScorecard` instances with hypothesis and assert `SecurityScorecard.model_validate_json(scorecard.model_dump_json()) == scorecard`
    - Assert enum values serialize as bare strings (e.g., `"HIGH"` not `"Severity.HIGH"`) and timestamps as ISO 8601 UTC
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 11`

  - [x]* 1.3 Write property test for aggregate consistency (model validator)
    - **Property 10: Aggregate Consistency (Model Validator)**
    - **Validates: Requirements 6.4, 6.5**
    - Assert valid scorecards pass validation; assert tampered summaries / duplicate gap_ids raise `ValidationError`
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 10`

  - [x]* 1.4 Write unit tests for schema field contracts and enum serialization
    - Assert `schema_version == "1.0"`, account_id 12-digit pattern enforcement, `SecurityGap` field set matches spec
    - Assert SecurityDimension / Severity serialize as bare strings and datetimes as ISO 8601 UTC
    - _Requirements: 6.1, 6.2, 6.6, 6.7, 6.8_

- [x] 2. Checkpoint - schema complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 3. Define the `SecurityBaseline` model and create the baseline JSON
  - [x] 3.1 Implement the `SecurityBaseline` Pydantic model in `acquirekit/agent/tools/security.py`
    - Implement `BaselineRule` with `check_type`, `description`, `severity`, `required_state`, `sensitive_ports` fields (all `extra="forbid"`)
    - Implement `DimensionBaseline` with `rules` list and `required_tags` list (for Tagging dimension)
    - Implement `SecurityBaseline` with `schema_version` and `dimensions: dict[str, DimensionBaseline]`
    - _Requirements: 1.2, 1.4_

  - [x] 3.2 Create the `acquirekit/baselines/security_baseline.json` file
    - Define rules across all 8 dimensions as specified in the design: IAM (wildcard_actions, wildcard_resources, mfa_enforcement, stale_credentials), Encryption (ebs, s3, rds), Network (unrestricted_ingress_sensitive, unrestricted_ingress_other), Logging (cloudtrail_enabled, vpc_flow_logs), Tagging (missing_required_tags with required_tags list), DataProtection (s3_public_access, s3_wildcard_principal), IncidentResponse (guardduty_enabled, security_hub_enabled), Compliance (config_recording, trusted_advisor)
    - _Requirements: 1.2, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9_

- [x] 4. Implement helpers and shared utilities
  - [x] 4.1 Implement `generate_gap_id` function and severity ranking in `acquirekit/agent/tools/security.py`
    - `generate_gap_id(dimension, resource_id, check_type)` produces SHA-256 hex digest (first 16 chars) of `"dimension|resource_id|check_type"`
    - Add `_SEVERITY_RANK` dict mapping `Severity` → int (CRITICAL=0, HIGH=1, MEDIUM=2, LOW=3, INFO=4)
    - Add `deduplicate_gaps(gaps: list[SecurityGap]) -> list[SecurityGap]` — group by gap_id, retain highest severity, return in deterministic order
    - Add module-level logger, `BaselineLoadError` and `OutputWriteError` custom exceptions
    - _Requirements: 5.7, 12.4_

  - [x]* 4.2 Write property test for deterministic gap ID generation
    - **Property 6: Deterministic Gap ID Generation**
    - **Validates: Requirements 12.4**
    - Assert same (dimension, resource_id, check_type) → same gap_id across invocations; distinct tuples → distinct gap_ids
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 6`

  - [x]* 4.3 Write property test for deduplication retains higher severity
    - **Property 7: Deduplication Retains Higher Severity**
    - **Validates: Requirements 5.7**
    - Generate lists of SecurityGap entries with shared gap_ids but different severities; assert deduplicate retains exactly one per gap_id with highest severity
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 7`

  - [x]* 4.4 Write unit tests for helpers
    - Test gap_id determinism and collision resistance; test severity ranking order; test deduplication edge cases (single entry, all same severity)
    - _Requirements: 5.7, 12.4_

- [x] 5. Checkpoint - baseline and helpers complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 6. Implement the RuleEngine (8 dimensions)
  - [x] 6.1 Implement `RuleEngine` class skeleton and IAM dimension in `acquirekit/agent/tools/security.py`
    - Implement `RuleEngine.__init__` and `evaluate()` with per-dimension and per-resource fault isolation (try/except pattern)
    - Implement `_evaluate_iam`: detect wildcard actions (CRITICAL), wildcard resources (HIGH), missing MFA (HIGH), stale credentials >90 days (MEDIUM)
    - Produce `SecurityGap` entries with all required fields populated, using `generate_gap_id` for deterministic IDs
    - _Requirements: 2.2, 3.1, 3.2, 3.3, 3.4, 3.5, 9.1_

  - [x] 6.2 Implement Encryption and Network dimensions in `acquirekit/agent/tools/security.py`
    - `_evaluate_encryption`: detect unencrypted EBS (HIGH), S3 without encryption (MEDIUM), RDS without storage encryption (HIGH)
    - `_evaluate_network`: detect 0.0.0.0/0 ingress on sensitive ports [22, 3389, 3306, 5432, 1433, 27017, 6379] (CRITICAL), other ports (HIGH)
    - _Requirements: 2.3, 2.4_

  - [x] 6.3 Implement Logging, Tagging, and DataProtection dimensions in `acquirekit/agent/tools/security.py`
    - `_evaluate_logging`: detect missing CloudTrail (CRITICAL), missing VPC Flow Logs (HIGH)
    - `_evaluate_tagging`: check required_tags from baseline against each resource's tags dict (severity from baseline)
    - `_evaluate_data_protection`: detect S3 public access (CRITICAL), S3 wildcard principal policies (HIGH)
    - _Requirements: 2.5, 2.6, 2.7_

  - [x] 6.4 Implement IncidentResponse and Compliance dimensions in `acquirekit/agent/tools/security.py`
    - `_evaluate_incident_response`: detect missing GuardDuty (HIGH), missing Security Hub (HIGH)
    - `_evaluate_compliance`: detect missing AWS Config recording (HIGH), missing Trusted Advisor (MEDIUM)
    - Ensure deterministic ordering: sort gaps by (dimension, severity_rank, gap_id) before returning
    - _Requirements: 2.8, 2.9, 3.5_

  - [x]* 6.5 Write property test for dimension coverage completeness
    - **Property 1: Dimension Coverage Completeness**
    - **Validates: Requirements 1.2, 2.1**
    - Assert RuleEngine attempts all 8 dimensions for any valid inventory + baseline; all baseline-referenced dimensions are recognized SecurityDimension members
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 1`

  - [x]* 6.6 Write property test for rule violation detection
    - **Property 2: Rule Violation Detection**
    - **Validates: Requirements 2.2, 2.3, 2.4, 2.6, 2.7**
    - For resources with known violations (wildcard IAM, unencrypted EBS, open SG, missing tags), assert at least one SecurityGap produced in the correct dimension with matching severity
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 2`

  - [x]* 6.7 Write property test for SecurityGap field completeness
    - **Property 3: SecurityGap Field Completeness**
    - **Validates: Requirements 3.2, 12.1, 12.2, 12.3**
    - Assert all gaps produced by RuleEngine have: valid dimension, non-empty finding, valid severity, non-empty current_state, non-empty required_state, non-empty remediation, positive estimated_effort_hours
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 3`

  - [x]* 6.8 Write property test for RuleEngine determinism
    - **Property 4: RuleEngine Determinism**
    - **Validates: Requirements 3.3, 3.5**
    - Run RuleEngine.evaluate() twice with same inputs; assert identical SecurityGap entries in identical order with identical gap_ids
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 4`

  - [x]* 6.9 Write property test for fault isolation
    - **Property 5: Fault Isolation Preserves Partial Results**
    - **Validates: Requirements 3.4, 9.1, 9.2, 9.3**
    - Inject malformed resources; assert valid resources still produce gaps and skipped resources produce warnings; inject dimension failures and assert remaining dimensions produce results
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 5`

  - [x]* 6.10 Write unit tests for each dimension's detection logic
    - Test IAM wildcard detection, encryption checks, network 0.0.0.0/0 on sensitive ports, logging/tagging/data protection rules with crafted fixtures
    - _Requirements: 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9_

- [x] 7. Checkpoint - RuleEngine complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 8. Implement the ClaudeAnalyzer
  - [x] 8.1 Implement `ClaudeAnalyzer` class in `acquirekit/agent/tools/security.py`
    - Implement `__init__` with optional SessionManager injection for testability
    - Implement `analyze(inventory, baseline)` → (gaps, warnings) with graceful degradation on Bedrock failure
    - Implement `_build_prompt(inventory, baseline)` with system prompt enforcing read-only semantics (Req 10.3)
    - Implement `_extract_relevant_subset(inventory)` — extract only IAM roles with complex trust policies, cross-account references, security-relevant configs to minimize tokens (Req 4.2)
    - Implement `_parse_response(response_text)` — parse Claude JSON array into SecurityGap entries with all required fields (Req 4.3)
    - Set `MODEL_ID = "anthropic.claude-sonnet-4-20250514"` and `TIMEOUT_SECONDS = 60`
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 10.3, 11.2_

  - [x]* 8.2 Write property test for Claude response parsing
    - **Property 9: Claude Response Parsing**
    - **Validates: Requirements 4.3**
    - Generate valid JSON responses matching expected schema; assert _parse_response produces one SecurityGap per finding with all required fields populated and no data loss
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 9`

  - [x]* 8.3 Write unit tests for ClaudeAnalyzer
    - Test graceful degradation when Bedrock fails (returns empty gaps + warning)
    - Test read-only enforcement in system prompt content
    - Test relevant subset extraction minimizes token count
    - Test malformed Claude response → warning, no crash
    - _Requirements: 4.4, 4.5, 4.2_

- [x] 9. Implement the LiveFindingsCollector
  - [x] 9.1 Implement `LiveFindingsCollector` class in `acquirekit/agent/tools/security.py`
    - Implement `__init__` with SessionManager injection
    - Implement `collect()` → (gaps, warnings) with per-service fault isolation
    - Implement `_collect_security_hub()` — call securityhub:GetFindings with ACTIVE filter, map to SecurityGap entries
    - Implement `_collect_guardduty()` — call guardduty:ListDetectors + ListFindings + GetFindings, map to SecurityGap entries
    - Implement `_map_hub_severity(label)` — map Security Hub severity labels to Severity enum
    - Implement `_map_guardduty_severity(severity_float)` — map GuardDuty numeric severity (0-8.9) to Severity enum per design ranges
    - Implement `_map_hub_dimension(product_name, type_str)` — map finding type to SecurityDimension
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6_

  - [x]* 9.2 Write property test for live finding mapping completeness
    - **Property 8: Live Finding Mapping Completeness**
    - **Validates: Requirements 5.3, 5.4**
    - Assert _map_hub_severity produces valid Severity for all valid labels; assert _map_guardduty_severity produces valid Severity for all values in [0, 8.9] per defined ranges
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 8`

  - [x]* 9.3 Write unit tests for LiveFindingsCollector
    - Test Security Hub unavailable → warning + SecurityGap in IncidentResponse dimension (Req 5.5)
    - Test GuardDuty unavailable → warning + SecurityGap in IncidentResponse dimension (Req 5.6)
    - Test severity mapping boundary values (7.0, 6.9, 4.0, 3.9, 2.0, 1.9, 0.1, 0)
    - _Requirements: 5.5, 5.6, 5.3, 5.4_

- [x] 10. Checkpoint - all analysis components complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 11. Implement the SecurityAssessor orchestrator
  - [x] 11.1 Implement `SecurityAssessor` class in `acquirekit/agent/tools/security.py`
    - `__init__` with dependency injection for RuleEngine, ClaudeAnalyzer, LiveFindingsCollector, ScorecardRenderer (defaults construct production instances)
    - `assess(inventory_path, baseline_path, output_dir, live, profile)` — full pipeline: load/validate inputs → RuleEngine → ClaudeAnalyzer → LiveFindingsCollector (if live) → deduplicate → build SecurityScorecard → render JSON + Markdown
    - Input loading: deserialize and validate EnvironmentInventory (Req 1.1, 1.5) and SecurityBaseline (Req 1.2, 1.4)
    - Exit code management: 0=success, 2=input error, 3=output error (Req 8.5)
    - Per-dimension fault isolation: if entire dimension handler raises, record warning, continue (Req 9.2)
    - If all 8 dimensions fail: produce empty gaps + 8 warnings, exit 0 (Req 9.4)
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 5.7, 8.5, 9.2, 9.4_

  - [x]* 11.2 Write unit tests for SecurityAssessor orchestration
    - Test full pipeline with mocked components: RuleEngine + ClaudeAnalyzer + Deduplicator → valid SecurityScorecard
    - Test input validation errors (missing file → exit 2, malformed → exit 2)
    - Test live mode invokes LiveFindingsCollector; offline mode skips it
    - Test graceful degradation: all dimensions fail → valid scorecard with warnings
    - _Requirements: 1.1, 1.3, 1.5, 8.5, 9.2, 9.4_

- [x] 12. Implement the ScorecardRenderer and Markdown template
  - [x] 12.1 Implement the Jinja2 template `acquirekit/outputs/templates/scorecard_template.md`
    - Title with account ID + assessment timestamp; executive summary (total gaps, breakdown by severity, overall risk rating)
    - Findings grouped by dimension (8 sections) with gaps sorted CRITICAL→INFO within each section
    - Findings grouped by severity (CRITICAL → INFO sections)
    - Remediation priority list ordered by severity then estimated_effort_hours ascending
    - Warnings section when present; clean "no gaps — security posture meets baseline" body when empty
    - _Requirements: 7.2, 7.3_

  - [x] 12.2 Implement `ScorecardRenderer` class in `acquirekit/agent/tools/security.py`
    - `write_json(scorecard, output_dir)` uses `model_dump(mode="json")` with `json.dump(indent=2)` for human-readable JSON; ensures enums as bare strings, timestamps as ISO 8601
    - `write_markdown(scorecard, output_dir)` renders the Jinja2 template with `model_dump(mode="json")` for template data
    - Output write failures → `OutputWriteError` (path + OS message)
    - _Requirements: 7.1, 7.2, 7.4, 7.5_

  - [x]* 12.3 Write property test for Markdown rendering completeness
    - **Property 12: Markdown Rendering Completeness**
    - **Validates: Requirements 7.3**
    - Assert rendered Markdown contains executive summary, dimension sections, severity sections, and remediation priority list; every gap's finding text appears in output
    - hypothesis, min 100 iterations; tag `# Feature: security-posture-assessment, Property 12`

  - [x]* 12.4 Write unit tests for renderer
    - Test JSON output is valid and round-trippable (model_validate_json succeeds)
    - Test Markdown includes all required sections (Req 7.3)
    - Test output write error → OutputWriteError (Req 7.5)
    - Test empty scorecard → clean "meets baseline" message
    - _Requirements: 7.1, 7.2, 7.3, 7.5_

- [x] 13. Checkpoint - renderer complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 14. Implement the CLI entry point
  - [x] 14.1 Add a `__main__` entry point to `acquirekit/agent/tools/security.py`
    - Parse arguments: `--inventory` (required), `--baseline` (required), `--output-dir` (default `./outputs/`), `--live` (flag), `--profile` (optional)
    - Construct SecurityAssessor, call `assess()`, handle exit codes (0/2/3)
    - No AWS session for offline mode; SessionManager only when `--live` is set
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5_

  - [x]* 14.2 Write unit tests for CLI argument parsing and exit codes
    - Test offline mode makes no AWS calls (Req 8.3)
    - Test missing inventory → exit 2 (Req 1.3)
    - Test missing baseline → exit 2 (Req 1.4)
    - Test unwritable output dir → exit 3 (Req 7.5)
    - _Requirements: 8.1, 8.3, 8.5_

- [x] 15. Wire integration and end-to-end validation
  - [x] 15.1 Write end-to-end integration test in `tests/unit/test_security.py`
    - Create a fixture inventory with known security violations (wildcard IAM, unencrypted EBS, open SG, missing tags)
    - Run SecurityAssessor in offline mode with the test baseline
    - Assert: SecurityScorecard is valid, expected gaps are detected, gap_ids are deterministic, severity assignments match baseline
    - Assert: JSON and Markdown outputs are written and well-formed
    - _Requirements: 1.1, 1.2, 2.1, 3.2, 3.5, 7.1, 7.2, 12.4_

  - [x]* 15.2 Write unit tests for read-only enforcement
    - Monkeypatch boto3.client mutating calls to raise; assert SecurityAssessor in live mode only calls read-only APIs (Describe*, List*, Get*, BatchGet*)
    - Assert ClaudeAnalyzer system prompt contains read-only instructions
    - _Requirements: 10.1, 10.2, 10.3_

- [x] 16. Final checkpoint - full feature complete
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional test sub-tasks and can be skipped for a faster MVP, but the 12 property tests are the core correctness guarantees for this module.
- Each task references specific requirements clauses (EARS-formatted) for traceability.
- The 12 correctness properties from the design each map to exactly one property-based test sub-task: Properties 1-5 under the RuleEngine; Property 6-7 under helpers; Property 8 under LiveFindingsCollector; Property 9 under ClaudeAnalyzer; Properties 10-11 under the schema; Property 12 under the renderer.
- Property tests use **hypothesis** (min 100 iterations) and carry a `# Feature: security-posture-assessment, Property N` tag comment.
- Unit tests use **pytest**. `moto` is used for AWS API mocking in LiveFindingsCollector and read-only enforcement tests.
- Checkpoints (tasks 2, 5, 7, 10, 13, 16) ensure incremental validation at each major milestone.
- The module follows the **hybrid connectivity model**: RuleEngine is fully offline and deterministic; ClaudeAnalyzer requires Bedrock; LiveFindingsCollector requires Security Hub/GuardDuty access. All with graceful degradation.
- The ClaudeAnalyzer uses model ID `anthropic.claude-sonnet-4-20250514` per tech stack requirements.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "1.3", "1.4", "3.1", "3.2"] },
    { "id": 2, "tasks": ["4.1"] },
    { "id": 3, "tasks": ["4.2", "4.3", "4.4", "6.1"] },
    { "id": 4, "tasks": ["6.2", "6.3", "6.4"] },
    { "id": 5, "tasks": ["6.5", "6.6", "6.7", "6.8", "6.9", "6.10", "8.1", "9.1"] },
    { "id": 6, "tasks": ["8.2", "8.3", "9.2", "9.3", "11.1"] },
    { "id": 7, "tasks": ["11.2", "12.1", "12.2"] },
    { "id": 8, "tasks": ["12.3", "12.4", "14.1"] },
    { "id": 9, "tasks": ["14.2", "15.1", "15.2"] }
  ]
}
```
