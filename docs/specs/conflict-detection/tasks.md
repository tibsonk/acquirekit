# Implementation Plan: Module 3 — Conflict Detection

## Overview

This plan builds Module 3 (Conflict Detection) bottom-up to keep dependencies clean: the
`ConflictReport` schema is the contract everything else depends on, so it comes first; then the
analyzer protocol and shared helpers; then the five analyzers (parallelizable); then the
`BaselineLoader`, the `ConflictDetector` orchestrator, and the renderer + Jinja2 template; and
finally the CLI entry point. Tests are layered on top — unit tests per analyzer, the 11
property-based tests (hypothesis, 100+ iterations each), the fixture-based regression test, and a
performance smoke test. Every code path is pure and read-only; the module makes no AWS calls.

All implementation is in Python 3.11+ with Pydantic v2, per the design and `tech.md`.

- Module: `acquirekit/agent/tools/conflicts.py`
- Schema: `acquirekit/outputs/schemas/conflict_schema.py`
- Template: `acquirekit/outputs/templates/conflict_template.md`
- Tests: `tests/unit/test_conflicts.py`

## Tasks

- [x] 1. Define the `ConflictReport` output schema
  - [x] 1.1 Implement the schema models in `acquirekit/outputs/schemas/conflict_schema.py`
    - Add the `ConflictType` enum (CIDR_OVERLAP, NAMING_COLLISION, IAM_CONTRADICTION, SECURITY_GROUP_OVERLAP, RESOURCE_QUOTA), inheriting from `str, Enum`
    - Import and reuse the shared `Severity` enum from `inventory_schema` (do NOT redefine it)
    - Implement `ConflictEntry` with fields: `conflict_id`, `conflict_type`, `severity`, `title`, `description`, `acquired_resource_id`, `parent_resource_id`, `recommended_resolution`, `metadata` (all with `extra="forbid"`)
    - Implement `ConflictSummary` (`total_conflicts`, `conflicts_by_type`, `conflicts_by_severity`) and `AnalysisWarning` (`analyzer`, `message`, `skipped_resource`)
    - Implement `ConflictReport` with `schema_version="1.0"`, 12-digit account-id patterns, `analysis_timestamp`, `conflicts`, `summary`, `analysis_warnings`
    - Add the single `model_validator(mode="after")` enforcing total==len, per-type/per-severity sums match actuals, and unique `conflict_id`
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8, 7.10, 7.11, 12.3, 12.4_

  - [x]* 1.2 Write property test for ConflictReport serialization round-trip
    - **Property 1: ConflictReport serialization round-trip**
    - **Validates: Requirements 7.9, 12.1, 12.2**
    - Generate valid `ConflictReport` instances and assert `model_validate_json(model_dump_json(indent=2)) == report`
    - hypothesis, min 100 iterations; tag `# Feature: conflict-detection, Property 1`

  - [x]* 1.3 Write property test for aggregate consistency and unique IDs
    - **Property 4: ConflictReport aggregate consistency and unique IDs**
    - **Validates: Requirements 7.5, 7.6, 7.7, 7.8, 7.11**
    - Assert valid reports pass; assert tampered summaries / duplicate IDs raise `ValidationError`
    - hypothesis, min 100 iterations; tag `# Feature: conflict-detection, Property 4`

  - [x]* 1.4 Write unit tests for schema field contracts and enum serialization
    - Assert `schema_version == "1.0"`, account-id pattern enforcement, `ConflictEntry` field set
    - Assert Severity / ConflictType serialize as bare strings and datetimes as ISO 8601 UTC
    - _Requirements: 7.1, 7.2, 7.10, 12.3, 12.4_

- [x] 2. Checkpoint - schema complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 3. Implement the analyzer protocol and shared helpers
  - [x] 3.1 Define the `ConflictAnalyzer` protocol and module skeleton in `acquirekit/agent/tools/conflicts.py`
    - Add the `typing.Protocol` with `name: str` and `analyze(acquired, parent) -> tuple[list[ConflictEntry], list[AnalysisWarning]]`
    - Add module-level logger, and the `BaselineLoadError` and `OutputWriteError` custom exceptions
    - _Requirements: 9.1, 9.2_

  - [x] 3.2 Implement the deterministic `conflict_id` content-hash helper
    - Build `conflict_id = f"{conflict_type.value}-{sha1(canonical_key)[:12]}"` from a sorted/canonical key so swapping sides yields the same ID
    - _Requirements: 2.10, 10.6, 7.11_

  - [x] 3.3 Implement the `_cidrs_overlap` helper
    - Use `ipaddress.ip_network(..., strict=False).overlaps(...)`; return overlap-range string or `None`; raise `ValueError` for malformed input (caller converts to warning)
    - _Requirements: 2.8, 2.9_

  - [x]* 3.4 Write unit tests for the helpers
    - Test `conflict_id` determinism and order-independence; test `_cidrs_overlap` symmetry and malformed-input `ValueError`
    - _Requirements: 2.8, 2.10, 10.6_

- [x] 4. Implement the CIDR analyzer
  - [x] 4.1 Implement `CIDRAnalyzer.analyze` in `acquirekit/agent/tools/conflicts.py`
    - Collect labeled VPC (primary + additional) and subnet CIDRs per side; pre-parse with malformed-string isolation into `AnalysisWarning` (Req 2.9)
    - Pairwise overlap check; VPC-level → CRITICAL, subnet-level-only → HIGH; record both CIDRs + overlap range + both resource IDs in `metadata`
    - Set VPC vs subnet resolution strings; dedupe by `conflict_id`
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 10.1, 10.2_

  - [x]* 4.2 Write property test for CIDR overlap detection correctness and severity
    - **Property 2: CIDR overlap detection is correct, severity-ranked, and complete**
    - **Validates: Requirements 2.1, 2.2, 2.3, 2.4, 2.5, 10.1, 10.2**
    - hypothesis min 200 iterations; tag `# Feature: conflict-detection, Property 2`

  - [x]* 4.3 Write property test for CIDR symmetry
    - **Property 3: CIDR detection is symmetric**
    - **Validates: Requirements 2.10**
    - Assert `{ids}` from `analyze(a,b)` equals `{ids}` from `analyze(b,a)`; hypothesis min 200 iterations; tag `# Feature: conflict-detection, Property 3`

  - [x]* 4.4 Write unit tests for CIDR edge cases
    - Empty `vpcs` either side → zero conflicts; malformed CIDR → skip + warning; resolution-string content for VPC vs subnet
    - _Requirements: 1.4, 1.5, 2.6, 2.7, 2.9_

- [x] 5. Implement the naming analyzer
  - [x] 5.1 Implement `NamingAnalyzer.analyze` in `acquirekit/agent/tools/conflicts.py`
    - IAM role names: case-sensitive → HIGH; S3 buckets (filter `AWS::S3::Bucket`): case-insensitive → CRITICAL; Lambda (filter `AWS::Lambda::Function`): case-sensitive, same-region → MEDIUM
    - Populate both ARNs/resource IDs and a prefix-convention resolution (`acquired-<name>`)
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9, 10.2, 10.3_

  - [x]* 5.2 Write property test for naming collision detection and case rules
    - **Property 8: Naming collision detection with correct case rules**
    - **Validates: Requirements 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.9, 10.2, 10.3**
    - Include the case-difference distinction (S3 collides, IAM/Lambda do not); hypothesis min 100 iterations; tag `# Feature: conflict-detection, Property 8`

  - [x]* 5.3 Write unit tests for naming resolution strings and ARN fallback
    - Resolution suggests prefix strategy (Req 3.8); resource ID used when ARN absent (Req 3.7)
    - _Requirements: 3.7, 3.8_

- [x] 6. Implement the IAM analyzer
  - [x] 6.1 Implement `IAMAnalyzer.analyze` in `acquirekit/agent/tools/conflicts.py`
    - Wildcard principal `"Principal": "*"` → CRITICAL; external account trust (outside `{acquired, parent}` ids) → HIGH; `AdministratorAccess`/`PowerUserAccess` or `Allow Action:* Resource:*` → HIGH
    - Include role name, role ARN, offending clause in `description`/`metadata`; only acquired-side roles produce entries
    - Unparseable trust policy → `AnalysisWarning`, skip role, continue
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 10.1, 10.2_

  - [x]* 6.2 Write property test for IAM contradiction detection and severity
    - **Property 9: IAM contradiction detection with correct severity**
    - **Validates: Requirements 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 10.1, 10.2**
    - hypothesis min 100 iterations; tag `# Feature: conflict-detection, Property 9`

  - [x]* 6.3 Write unit tests for unparseable trust policy handling
    - Non-JSON trust policy → skip + `AnalysisWarning`, remaining roles still analyzed
    - _Requirements: 4.7_

- [x] 7. Implement the security group analyzer
  - [x] 7.1 Implement `SecurityGroupAnalyzer.analyze` in `acquirekit/agent/tools/conflicts.py`
    - Filter resources by `resource_type == "AWS::EC2::SecurityGroup"`; read ingress from `properties` (IpPermissions shape)
    - `0.0.0.0/0` on sensitive ports {22, 3389, 3306, 5432, 1433, 27017, 6379} → CRITICAL; otherwise → HIGH
    - Relational rule: acquired ingress CIDR overlapping a parent VPC CIDR with no matching parent allowance → flagged
    - Record SG IDs, protocol/port/source CIDR, affected VPC IDs; restrict-source resolution; missing keys → warning, continue
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 10.1, 10.2_

  - [x]* 7.2 Write property test for security group severity classification
    - **Property 10: Security group severity classification**
    - **Validates: Requirements 5.2, 5.3, 5.4, 5.6, 10.1, 10.2**
    - hypothesis min 100 iterations; tag `# Feature: conflict-detection, Property 10`

  - [x]* 7.3 Write unit tests for SG relational rule and extraction filter
    - Crafted fixture for the parent-overlap-with-no-allowance rule (Req 5.1); extraction filter (Req 5.6); resolution string (Req 5.5)
    - _Requirements: 5.1, 5.5, 5.6_

- [x] 8. Implement the quota analyzer
  - [x] 8.1 Implement `QuotaAnalyzer.analyze` in `acquirekit/agent/tools/conflicts.py`
    - VPCs/region combined > 5 → MEDIUM; EIPs/region (filter `AWS::EC2::EIP`) combined > 5 → MEDIUM; IAM roles/account combined > 1000 → MEDIUM
    - Record resource type, combined count, default limit in `metadata`; Service-Quotas-increase resolution
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 10.3_

  - [x]* 8.2 Write property test for resource quota conflict detection
    - **Property 11: Resource quota conflict detection**
    - **Validates: Requirements 6.1, 6.2, 6.3, 6.4, 6.5, 10.3**
    - hypothesis min 100 iterations; tag `# Feature: conflict-detection, Property 11`

- [x] 9. Checkpoint - all five analyzers implemented
  - Ensure all tests pass, ask the user if questions arise.

- [x] 10. Implement the baseline loader
  - [x] 10.1 Implement `BaselineLoader.load` in `acquirekit/agent/tools/conflicts.py`
    - Read a JSON file path and validate as `EnvironmentInventory`
    - Missing/unreadable file → `BaselineLoadError` (path + OS message); malformed content → `pydantic.ValidationError` with field path
    - _Requirements: 1.6, 1.7, 1.3_

  - [x]* 10.2 Write unit tests for baseline loading
    - Round-trip a valid JSON file (Req 1.6); missing file → `BaselineLoadError` (Req 1.7)
    - _Requirements: 1.6, 1.7_

- [x] 11. Implement the ConflictDetector orchestrator
  - [x] 11.1 Implement `ConflictDetector` in `acquirekit/agent/tools/conflicts.py`
    - `__init__` installs the default five analyzers in canonical order; `detect` re-validates both inputs (Req 1.1–1.3)
    - Run analyzers with per-analyzer `try/except` fault isolation, appending one `AnalysisWarning` per failed analyzer (Req 9.1, 9.3)
    - Global dedupe by `conflict_id`; deterministic sort by (conflict_type, severity_rank, conflict_id); build `ConflictSummary`; assemble `ConflictReport`
    - Add `detect_from_paths` convenience wrapper using `BaselineLoader`; never call any AWS API
    - _Requirements: 1.1, 1.2, 1.3, 9.1, 9.3, 9.4, 9.5, 10.6, 11.3_

  - [x]* 11.2 Write property test for detection determinism
    - **Property 5: Detection is deterministic**
    - **Validates: Requirements 10.6**
    - Two invocations yield identical conflict sets (ids/types/severities), modulo timestamp; hypothesis min 100 iterations; tag `# Feature: conflict-detection, Property 5`

  - [x]* 11.3 Write property test for defensive completion when an analyzer fails
    - **Property 6: One analyzer failing never aborts the report**
    - **Validates: Requirements 9.1, 9.3**
    - Replace one analyzer with a raising stub; assert valid report with remaining conflicts + exactly one naming `AnalysisWarning`; hypothesis min 100 iterations; tag `# Feature: conflict-detection, Property 6`

  - [x]* 11.4 Write property test for AWS purity
    - **Property 7: Module makes no AWS API calls**
    - **Validates: Requirements 9.4**
    - Monkeypatch `boto3.client` (and AWS calls) to raise; assert `detect()` still completes; hypothesis min 100 iterations; tag `# Feature: conflict-detection, Property 7`

  - [x]* 11.5 Write unit tests for input validation and disjoint inventories
    - Malformed acquired/parent → `ValidationError` with field path (Req 1.2, 1.3); disjoint resource types → zero conflicts, valid report (Req 9.5)
    - _Requirements: 1.2, 1.3, 9.5_

- [x] 12. Checkpoint - detector wired and orchestration verified
  - Ensure all tests pass, ask the user if questions arise.

- [x] 13. Implement the report renderer and Markdown template
  - [x] 13.1 Implement the Jinja2 template `acquirekit/outputs/templates/conflict_template.md`
    - Title with both account IDs + analysis timestamp; executive summary table (counts by type and severity)
    - Per-type sections with conflicts sorted CRITICAL→INFO; each conflict's title, description, affected resource IDs, recommended resolution
    - `analysis_warnings` section when present; clean "no conflicts — environments appear compatible for integration" body when empty
    - _Requirements: 8.2, 8.3, 8.4, 8.5, 8.6_

  - [x] 13.2 Implement `ConflictReportRenderer` in `acquirekit/outputs/`
    - `write_json` uses `model_dump_json(indent=2)` (round-trippable); `write_markdown` renders the Jinja2 template with type-grouping and severity sort
    - Output write failures → `OutputWriteError` (path + OS message)
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 12.1_

  - [x]* 13.3 Write snapshot/example tests for Markdown rendering
    - Grouping by type, CRITICAL→INFO sort within group (Req 8.3), executive summary (Req 8.4), per-conflict resolution (Req 8.5), empty-report body (Req 8.6)
    - _Requirements: 8.3, 8.4, 8.5, 8.6_

- [x] 14. Implement the CLI entry point
  - [x] 14.1 Add a `__main__` entry point to `acquirekit/agent/tools/conflicts.py`
    - Read acquired + parent JSON paths, run `detect_from_paths`, write JSON + Markdown via the renderer; no AWS session constructed
    - _Requirements: 8.1, 8.2, 9.4_

- [x] 15. Add the fixture-based regression test
  - [x]* 15.1 Write the end-to-end fixture regression test in `tests/unit/test_conflicts.py`
    - Load `sample_account_data.json` (acquired) + `sample_parent_baseline.json` (parent), run `detect`, assert the conflict set matches `tests/fixtures/expected_conflicts.json` (including the intentional CIDR overlap), with stable ordering/IDs
    - _Requirements: 2.1, 2.3, 7.4, 10.6_

- [x] 16. Add the performance smoke test
  - [x]* 16.1 Write the timed performance smoke test in `tests/unit/test_conflicts.py`
    - 500 VPCs × 50 subnets per side → CIDR analysis < 30s (Req 11.1); 5000 resources per side → full `detect` < 60s (Req 11.2); single execution, not PBT
    - _Requirements: 11.1, 11.2_

- [x] 17. Final checkpoint - full feature complete
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional test sub-tasks and can be skipped for a faster MVP, but the 11 property tests and the fixture regression test are the core correctness guarantees for this module.
- Each task references specific requirements clauses for traceability.
- The 11 correctness properties from the design each map to exactly one property-based test sub-task (Properties 1, 4 under the schema; 2, 3 under CIDR; 8 naming; 9 IAM; 10 SG; 11 quota; 5, 6, 7 under the detector).
- Property tests use **hypothesis** (min 100 iterations; CIDR detection/symmetry at 200) and carry a `# Feature: conflict-detection, Property N` tag comment.
- Unit tests use **pytest**. No `moto` is needed except in the Property 7 purity test, which monkeypatches `boto3.client` to raise.
- Checkpoints (tasks 2, 9, 12, 17) ensure incremental validation at each major milestone.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "1.3", "1.4", "3.1"] },
    { "id": 2, "tasks": ["3.2", "3.3"] },
    { "id": 3, "tasks": ["3.4", "4.1", "5.1", "6.1", "7.1", "8.1", "10.1"] },
    { "id": 4, "tasks": ["4.2", "4.3", "4.4", "5.2", "5.3", "6.2", "6.3", "7.2", "7.3", "8.2", "10.2", "11.1", "13.1"] },
    { "id": 5, "tasks": ["11.2", "11.3", "11.4", "11.5", "13.2", "14.1"] },
    { "id": 6, "tasks": ["13.3", "15.1", "16.1"] }
  ]
}
```
