# Implementation Plan: Module 5 — Integration Tracker

## Overview

This plan builds Module 5 (Integration Tracker) bottom-up following the established AcquireKit
pattern: schema → components → orchestrator → renderer → CLI → tests. The `TrackerStatus` Pydantic
schema is the contract everything else depends on, so it comes first. Then the mapping table JSON,
followed by the five components (Task_Mapper, Config_Poller, Blocker_Detector, Status_Resolver,
Dashboard_Renderer), the Integration_Tracker orchestrator, the Jinja2 template, and finally the CLI
entry point. Tests are layered on top — unit tests per component, the 12 property-based tests
(hypothesis, 100+ iterations each), and moto-based AWS Config mocking for the poller.

The module is **stateless**: each invocation produces an independent `TrackerStatus` snapshot.
It is **strictly read-only**: only `config:GetComplianceDetailsByConfigRule`,
`config:DescribeComplianceByConfigRule`, `config:DescribeConfigRules`, and `sts:AssumeRole` are called.

All implementation is in Python 3.11+ with Pydantic v2, per the design and `tech.md`.

- Module: `acquirekit/agent/tools/tracker.py`
- Schema: `acquirekit/outputs/schemas/tracker_schema.py`
- Template: `acquirekit/outputs/templates/tracker_template.md`
- Mapping table: `acquirekit/baselines/tracker_mapping.json`
- Unit tests: `tests/unit/test_tracker.py`
- Property tests: `tests/unit/test_tracker_properties.py`

## Tasks

- [x] 1. Define the `TrackerStatus` output schema
  - [x] 1.1 Implement the schema models in `acquirekit/outputs/schemas/tracker_schema.py`
    - Add the `TaskStatus` enum (`NOT_STARTED`, `IN_PROGRESS`, `COMPLETED`, `BLOCKED`) inheriting from `str, Enum`
    - Add the `ComplianceStatus` enum (`COMPLIANT`, `NON_COMPLIANT`, `NOT_APPLICABLE`, `INSUFFICIENT_DATA`)
    - Implement `TaskProgress` with fields: `task_id`, `phase_number`, `description`, `status`, `mapped_config_rules`, `compliance_results`, `planned_completion_date`, `actual_completion_date`, `blockers`
    - Implement `BlockerEntry` with fields: `blocked_task_id`, `blocking_task_ids`, `reason`
    - Implement `TrackerSummary` with fields: `total_tasks`, `completed`, `in_progress`, `not_started`, `blocked`, `completion_percentage` (constrained 0.0–100.0)
    - Implement `TrackerStatus` with fields: `schema_version="1.0"`, `plan_id`, `polled_at`, `task_progress`, `summary`, `blockers`, `analysis_warnings`
    - Add three `model_validator(mode="after")` methods enforcing: count consistency (total_tasks == len(task_progress)), partition completeness (status counts sum to total), percentage accuracy (completed/total*100)
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 6.9, 6.10, 6.11, 12.1, 12.2, 12.3_

  - [x]* 1.2 Write property test for TrackerStatus serialization round-trip
    - **Property 8: Serialization Round Trip**
    - **Validates: Requirements 6.10, 12.8**
    - Generate valid `TrackerStatus` instances via hypothesis and assert `TrackerStatus.model_validate_json(status.model_dump_json()) == status`
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 8`

  - [x]* 1.3 Write property test for count consistency
    - **Property 1: Count Consistency**
    - **Validates: Requirements 6.6, 12.1**
    - Generate valid TrackerStatus instances and assert `summary.total_tasks == len(task_progress)`; assert tampered counts raise `ValidationError`
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 1`

  - [x]* 1.4 Write property test for partition completeness
    - **Property 2: Partition Completeness**
    - **Validates: Requirements 6.7, 12.2**
    - Assert `completed + in_progress + not_started + blocked == total_tasks`; assert tampered partitions raise `ValidationError`
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 2`

  - [x]* 1.5 Write property test for percentage accuracy
    - **Property 3: Percentage Accuracy**
    - **Validates: Requirements 6.8, 12.3, 12.10**
    - Assert `completion_percentage == (completed / total_tasks) * 100` when total > 0, and 0.0 when total == 0
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 3`

- [x] 2. Checkpoint - schema complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 3. Create the mapping table and implement Task_Mapper
  - [x] 3.1 Create the mapping table JSON file at `acquirekit/baselines/tracker_mapping.json`
    - Define the `{"mappings": {...}, "version": "1.0"}` structure
    - Include default keyword → Config rule mappings: security group, iam policy, encryption, vpc peering, cidr, tagging, logging
    - _Requirements: 2.2, 2.5_

  - [x] 3.2 Implement `TaskMapping` model and `TaskMapper` class in `acquirekit/agent/tools/tracker.py`
    - Define `TaskMapping` Pydantic model: `task_id`, `phase_number`, `description`, `owner`, `priority`, `dependencies`, `mapped_config_rules`
    - Implement `__init__` with optional `mapping_table_path` parameter
    - Implement `load_mapping_table` with JSON file loading and fallback to `DEFAULT_MAPPING_TABLE` on error
    - Implement `map_tasks` iterating over task dicts, calling `_match_keywords` for each
    - Implement `_match_keywords` with case-insensitive substring matching, deduplication of rule names
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6_

  - [x]* 3.3 Write property test for mapping determinism
    - **Property 12: Mapping Determinism**
    - **Validates: Requirements 2.1, 2.4**
    - Assert repeated calls with same (description, mapping_table) produce identical rule sets
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 12`

  - [x]* 3.4 Write unit tests for Task_Mapper
    - Test keyword matching (case-insensitive substring); test fallback to defaults on missing file; test zero-match tasks get empty rule list; test deduplication when multiple keywords match
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6_

- [x] 4. Implement Config_Poller
  - [x] 4.1 Implement `ComplianceResult` dataclass and `ConfigPoller` class in `acquirekit/agent/tools/tracker.py`
    - Define `ComplianceResult` dataclass: `rule_name`, `status` (ComplianceStatus), `non_compliant_resources`, `error`
    - Implement `__init__` accepting `SessionManager` and `region`
    - Implement `poll_compliance` deduplicating rules across all tasks, calling `_poll_single_rule` for each
    - Implement `_poll_single_rule` with full pagination via NextToken, catching `NoSuchConfigRuleException`, `AccessDeniedException`, and other `ClientError` — never raises
    - Implement `_interpret_evaluations` with priority: any NON_COMPLIANT → NON_COMPLIANT; all COMPLIANT/NOT_APPLICABLE → COMPLIANT; any INSUFFICIENT_DATA → INSUFFICIENT_DATA; empty → NOT_APPLICABLE
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8_

  - [x]* 4.2 Write unit tests for ConfigPoller with moto
    - Use `moto` to mock AWS Config API; test pagination handling; test `NoSuchConfigRuleException` → warning, partial results; test `AccessDeniedException` → warning, partial results; test all-compliant → COMPLIANT; test mixed results
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 9.1, 9.2, 9.4_

- [x] 5. Implement Blocker_Detector
  - [x] 5.1 Implement `BlockerInfo` dataclass and `BlockerDetector` class in `acquirekit/agent/tools/tracker.py`
    - Define `BlockerInfo` dataclass: `blocked_task_id`, `blocking_task_ids`, `reason`
    - Implement `__init__`
    - Implement `detect_blockers` accepting `task_mappings` and `completed_task_ids`
    - Implement `_build_dependency_graph` creating a `networkx.DiGraph` with edge dep → task
    - Implement `_detect_cycles` via `nx.simple_cycles` — mark all cycle members BLOCKED with "Circular dependency detected" reason
    - For non-cycle tasks: check if all dependency task_ids are in `completed_task_ids`; unmet deps → BLOCKED
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6_

  - [x]* 5.2 Write property test for blocker validity
    - **Property 6: Blocker Validity**
    - **Validates: Requirements 5.1, 5.5, 12.6**
    - Assert every BLOCKED task has non-empty blockers; assert no blocker references a COMPLETED task; assert non-BLOCKED tasks have empty blockers
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 6`

  - [x]* 5.3 Write property test for dependency enforcement
    - **Property 9: Dependency Enforcement**
    - **Validates: Requirements 5.5, 12.9**
    - Assert no task with unmet dependencies can have status COMPLETED
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 9`

  - [x]* 5.4 Write unit tests for BlockerDetector
    - Test linear dependency chain (A→B→C, only A completed → B unblocked, C blocked); test circular dependency detection; test all deps completed → not blocked; test empty dependencies → never blocked
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6_

- [x] 6. Implement Status_Resolver
  - [x] 6.1 Implement `StatusResolver` class in `acquirekit/agent/tools/tracker.py`
    - Implement `resolve_statuses` iterating over task_mappings, calling `_resolve_single_task` for each
    - Implement `_resolve_single_task` with priority-ordered decision tree:
      1. task_id in blocker_map → BLOCKED
      2. zero mapped rules → NOT_STARTED
      3. all rules have error → NOT_STARTED (add warning)
      4. all accessible rules COMPLIANT/NOT_APPLICABLE → COMPLETED (set actual_completion_date)
      5. all accessible rules INSUFFICIENT_DATA → IN_PROGRESS
      6. otherwise (at least one NON_COMPLIANT) → IN_PROGRESS
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7_

  - [x]* 6.2 Write property test for completion correctness
    - **Property 7: Completion Correctness**
    - **Validates: Requirements 4.1, 12.7**
    - Assert every COMPLETED task has all mapped rules COMPLIANT or NOT_APPLICABLE; assert no task with NON_COMPLIANT or INSUFFICIENT_DATA rules is COMPLETED
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 7`

  - [x]* 6.3 Write property test for status determinism
    - **Property 10: Status Determinism**
    - **Validates: Requirements 4.6, 11.4**
    - Assert repeated invocations with same inputs produce identical TaskProgress assignments
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 10`

  - [x]* 6.4 Write unit tests for StatusResolver
    - Test each branch of the decision tree: blocked task; zero rules; all-error rules; all-compliant; all-insufficient-data; mixed non-compliant; NOT_APPLICABLE treated as satisfied
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 9.6_

- [x] 7. Checkpoint - core components complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 8. Implement Dashboard_Renderer and Jinja2 template
  - [x] 8.1 Create the Jinja2 template at `acquirekit/outputs/templates/tracker_template.md`    - Executive summary section: completion %, counts by status, poll timestamp
    - Per-phase task tables: status, mapped rules, compliance state within phase groups
    - Blockers section: blocked tasks with blocking dependencies and recommended actions
    - Timeline section: planned vs actual completion dates for completed tasks
    - Completion banner when all tasks are COMPLETED
    - Use status indicators without abbreviation (COMPLETED, IN_PROGRESS, NOT_STARTED, BLOCKED)
    - _Requirements: 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8_

  - [x] 8.2 Implement `DashboardRenderer` class in `acquirekit/agent/tools/tracker.py`
    - Implement `__init__` with optional `template_dir` defaulting to `acquirekit/outputs/templates/`
    - Implement `render` returning tuple of (json_path, markdown_path)
    - Implement `_render_json` using `model_dump_json(indent=2)`
    - Implement `_render_markdown` loading `tracker_template.md` via Jinja2 `FileSystemLoader`
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8_

  - [x]* 8.3 Write unit tests for DashboardRenderer
    - Test JSON output is valid and round-trips; test Markdown contains executive summary, per-phase sections, blockers section; test completion banner appears when all tasks COMPLETED; test empty task list renders cleanly
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8_

- [x] 9. Implement Integration_Tracker orchestrator
  - [x] 9.1 Implement `TrackerRequest`, `TrackerResult`, and `IntegrationTracker` class in `acquirekit/agent/tools/tracker.py`
    - Define `TrackerRequest` Pydantic model: `plan_path`, `output_dir`, `live`, `role_arn`, `external_id`, `region`, `mapping_table_path`
    - Define `TrackerResult` Pydantic model: `tracker_status`, `json_path`, `markdown_path`
    - Implement `__init__` accepting optional `SessionManager`
    - Implement `track(request)` executing the full pipeline: load plan → extract tasks → map → poll (if live) → detect blockers → resolve statuses → build TrackerStatus → render
    - Implement `_load_plan` with Pydantic validation; raise `FileNotFoundError` or `ValidationError`
    - Implement `_extract_tasks` extracting tracking-relevant fields from MergePlan phases/tasks
    - Implement `_build_summary` computing `TrackerSummary` from task progress list
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 9.3, 9.7, 11.1, 11.2, 11.3, 11.4, 11.5_

  - [x]* 9.2 Write property test for fault tolerance partial results
    - **Property 11: Fault Tolerance Partial Results**
    - **Validates: Requirements 9.1, 9.5, 9.7**
    - Mock ConfigPoller to return errors for some rules; assert valid TrackerStatus is still produced with appropriate `analysis_warnings`
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 11`

  - [x]* 9.3 Write property test for referential integrity
    - **Property 4: Referential Integrity**
    - **Validates: Requirements 1.4, 12.4**
    - Assert every task_id in tracker output exists in the source MergePlan; no phantom tasks introduced
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 4`

  - [x]* 9.4 Write property test for task ID uniqueness
    - **Property 5: Task ID Uniqueness**
    - **Validates: Requirements 12.5**
    - Assert no two TaskProgress entries share the same task_id
    - hypothesis, min 100 iterations; tag `# Feature: integration-tracker, Property 5`

  - [x]* 9.5 Write unit tests for IntegrationTracker orchestrator
    - Test plan loading with valid MergePlan JSON; test FileNotFoundError on missing plan; test ValidationError on malformed plan; test dry-run mode (no --live) produces all NOT_STARTED; test empty plan produces valid TrackerStatus with 0% completion
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 9.7, 11.1, 11.2_

- [x] 10. Checkpoint - orchestrator wired and rendering verified
  - Ensure all tests pass, ask the user if questions arise.

- [x] 11. Implement the CLI entry point
  - [x] 11.1 Add a `__main__` block to `acquirekit/agent/tools/tracker.py`
    - Accept `--plan PATH` (required), `--output-dir PATH`, `--live`, `--role-arn`, `--external-id`, `--region`, `--mapping-table PATH`
    - Without `--live`: dry-run mode (all tasks NOT_STARTED, no AWS calls)
    - With `--live`: assume role via SessionManager, poll Config, produce real status
    - Print summary to stdout: overall completion %, tasks by status, output file paths
    - Exit code 0 on success, 1 on plan validation error, 2 on STS failure
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7, 8.8_

  - [x]* 11.2 Write unit tests for CLI entry point
    - Test valid invocation with dry-run; test missing --plan exits with code 1; test --live without --role-arn raises appropriate error; test stdout summary format
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7, 8.8_

- [x] 12. Implement read-only enforcement and security assertions
  - [x] 12.1 Add read-only API allowlist validation in `acquirekit/agent/tools/tracker.py`
    - Ensure ConfigPoller only calls `GetComplianceDetailsByConfigRule`, `DescribeComplianceByConfigRule`, `DescribeConfigRules`
    - Ensure no credentials, session tokens, or ExternalId values appear in output or logs
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5, 13.1, 13.2, 13.3, 13.4, 13.5_

  - [x]* 12.2 Write unit tests for read-only enforcement
    - Monkeypatch boto3 client to assert only read APIs are called; assert no secrets in TrackerStatus JSON output; assert no outbound calls beyond Config and STS
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5, 13.1, 13.2, 13.4_

- [x] 13. Final checkpoint - full feature complete
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional test sub-tasks and can be skipped for a faster MVP, but the 12 property tests are the core correctness guarantees for this module.
- Each task references specific requirements clauses for traceability.
- The 12 correctness properties from the design each map to exactly one property-based test sub-task:
  - Properties 1, 2, 3, 8 under the schema (tasks 1.2–1.5)
  - Property 12 under Task_Mapper (task 3.3)
  - Properties 6, 9 under Blocker_Detector (tasks 5.2–5.3)
  - Properties 7, 10 under Status_Resolver (tasks 6.2–6.3)
  - Properties 4, 5, 11 under the orchestrator (tasks 9.2–9.4)
- Property tests use **hypothesis** (min 100 iterations) and carry a `# Feature: integration-tracker, Property N` tag comment.
- Unit tests use **pytest**. **moto** is required for Config_Poller tests (mocking `GetComplianceDetailsByConfigRule`).
- **networkx** is used for Blocker_Detector dependency graph and cycle detection.
- The module is **stateless** — each poll produces a fresh snapshot with no persisted state.
- Checkpoints (tasks 2, 7, 10, 13) ensure incremental validation at each major milestone.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "1.3", "1.4", "1.5", "3.1"] },
    { "id": 2, "tasks": ["3.2"] },
    { "id": 3, "tasks": ["3.3", "3.4", "4.1", "5.1", "6.1"] },
    { "id": 4, "tasks": ["4.2", "5.2", "5.3", "5.4", "6.2", "6.3", "6.4", "8.1"] },
    { "id": 5, "tasks": ["8.2", "9.1"] },
    { "id": 6, "tasks": ["8.3", "9.2", "9.3", "9.4", "9.5", "11.1"] },
    { "id": 7, "tasks": ["11.2", "12.1"] },
    { "id": 8, "tasks": ["12.2"] }
  ]
}
```
