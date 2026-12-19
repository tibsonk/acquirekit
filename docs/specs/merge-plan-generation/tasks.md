# Implementation Plan: Module 4 — Merge Plan Generation

## Overview

This plan builds Module 4 (Merge Plan Generation) bottom-up following the established AcquireKit
pattern: **schema → helpers/components → orchestrator → renderer → CLI → tests**. The `MergePlan`
Pydantic v2 schema is the contract everything else depends on, so it comes first; then the
`PromptAssembler` (Jinja2 template + input summaries); then the `MergePlanGenerator` orchestrator
with its Bedrock invoke-validate-retry loop and `validate_response` helper; then the
`GraphRenderer` (networkx → Mermaid/DOT); then the `MergePlanRenderer` (JSON + Markdown); and
finally the CLI entry point. Property-based tests (7 from the design's Correctness Properties
section) validate structural invariants independently of Claude's output content.

The module's only external call is `bedrock:InvokeModel` — everything else operates on in-memory
Pydantic models. It is strictly read-only.

All implementation is in Python 3.11+ with Pydantic v2, per the design and `tech.md`.

- Schema: `acquirekit/outputs/schemas/merge_plan_schema.py`
- Implementation: `acquirekit/agent/tools/merge_plan.py`
- Template: `acquirekit/outputs/templates/merge_plan_template.md`
- Prompt: `acquirekit/agent/prompts/merge_plan_prompt.txt`
- Tests: `tests/unit/test_merge_plan.py`

## Tasks

- [x] 1. Define the `MergePlan` output schema
  - [x] 1.1 Implement the schema models in `acquirekit/outputs/schemas/merge_plan_schema.py`
    - Add the `Owner` enum (`acquired_team`, `parent_team`, `both`) inheriting from `str, Enum`
    - Add the `Priority` enum (`critical`, `high`, `medium`, `low`) inheriting from `str, Enum`
    - Implement `PlanTask` with fields: `task_id` (min_length=1, unique), `description`, `owner` (Owner enum), `effort_hours` (gt=0), `priority` (Priority enum), `dependencies` (list[str]), `is_quick_win` (bool, default False) — all with `extra="forbid"`
    - Implement `Phase` with fields: `phase_number` (ge=1), `name`, `objectives` (min 1), `estimated_duration_weeks` (ge=1.0, le=2.0), `tasks` (min 1 PlanTask), `risk_factors`, `success_criteria` — with `extra="forbid"`
    - Implement `MergePlanMetadata` with fields: `source_inventory_account_id` (12-digit pattern), `source_conflict_count` (ge=0), `source_scorecard_available` (bool), `model_id`
    - Implement `MergePlan` with fields: `schema_version` (default "1.0"), `acquired_account_id` (12-digit), `parent_account_id` (12-digit), `generated_at` (datetime), `phases` (min 1 Phase), `quick_wins` (list[str]), `total_estimated_weeks` (gt=0), `metadata` (MergePlanMetadata)
    - Add `model_validator(mode="after")` enforcing 5 invariants: (1) referential integrity — all dependency task_ids exist, (2) topological ordering — deps in earlier/equal phase, (3) quick win consistency — quick_wins match is_quick_win=True tasks, (4) aggregate consistency — total_estimated_weeks == sum of phase durations, (5) task ID uniqueness — no duplicate task_ids
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 4.8, 4.9, 4.10, 4.11, 4.12, 11.1, 11.2, 11.3, 11.4, 11.5_

  - [x]* 1.2 Write property test for serialization round-trip
    - **Property 6: Serialization round-trip**
    - **Validates: Requirements 4.10, 8.1, 11.6**
    - Generate valid `MergePlan` instances via hypothesis strategies and assert `MergePlan.model_validate_json(plan.model_dump_json()) == plan`
    - hypothesis, min 100 iterations; tag `# Feature: merge-plan-generation, Property 6`

  - [x]* 1.3 Write property test for aggregate duration consistency
    - **Property 3: Aggregate duration consistency**
    - **Validates: Requirements 4.8, 11.3**
    - Generate valid MergePlan instances and assert `total_estimated_weeks == sum(p.estimated_duration_weeks for p in phases)` within tolerance 0.001
    - hypothesis, min 100 iterations; tag `# Feature: merge-plan-generation, Property 3`

  - [x]* 1.4 Write property test for task ID uniqueness
    - **Property 5: Task ID uniqueness**
    - **Validates: Requirements 4.6, 11.5**
    - Generate valid MergePlan instances and assert all task_ids across all phases are unique; assert duplicate task_ids raise `ValidationError`
    - hypothesis, min 100 iterations; tag `# Feature: merge-plan-generation, Property 5`

  - [x]* 1.5 Write property test for phase duration bounds
    - **Property 7: Phase duration bounds**
    - **Validates: Requirements 4.5, 11.7**
    - Generate valid MergePlan instances and assert every phase has `1.0 <= estimated_duration_weeks <= 2.0`
    - hypothesis, min 100 iterations; tag `# Feature: merge-plan-generation, Property 7`

- [x] 2. Checkpoint - schema complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 3. Implement the Prompt Assembler
  - [x] 3.1 Implement `PromptAssembler` class in `acquirekit/agent/tools/merge_plan.py`
    - `__init__` loads Jinja2 template from `acquirekit/agent/prompts/merge_plan_prompt.txt`
    - `assemble()` produces deterministic prompt: sorts collections before inclusion (conflicts by id, resources by type)
    - `_summarize_inventory()` extracts: total resource count, resource types, regions, VPC count, IAM role count
    - `_summarize_conflicts()` extracts: total conflicts, conflicts by type, conflicts by severity, full descriptions + recommended resolutions
    - `_summarize_scorecard()` (when provided): security gaps, compliance findings, severity ratings
    - `_get_schema_spec()` returns the MergePlan JSON schema specification for prompt inclusion
    - Prompt includes prioritization rules: (1) security-critical gaps, (2) blocking conflicts, (3) compliance requirements, (4) operational efficiency
    - Prompt includes quick-win criteria: effort <= 8h + HIGH/CRITICAL → is_quick_win=True
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 5.1, 5.2, 5.3, 5.4, 5.5, 5.6_

  - [x] 3.2 Implement `assemble_retry()` method for error feedback injection
    - Attempt 2: Prepend error summary with `"Your previous response had these errors:\n{errors}\nPlease correct them and respond with valid JSON."`
    - Attempt 3: More explicit — include exact field paths, expected types/constraints, and full schema
    - _Requirements: 3.3, 3.4, 3.5_

  - [x] 3.3 Update the prompt template at `acquirekit/agent/prompts/merge_plan_prompt.txt`
    - Add Jinja2 template variables for inventory summary, conflict summary, scorecard summary (conditional), schema spec, prioritization rules, quick-win criteria
    - Include system context: role as AWS infrastructure architect planning M&A integration
    - Include output instruction: "Respond with valid JSON only, conforming exactly to the schema above."
    - Ensure no AWS credentials, secret ARNs, or access keys appear in the prompt
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 12.2, 12.3_

- [x] 4. Implement the `validate_response` helper
  - [x] 4.1 Implement `validate_response()` function in `acquirekit/outputs/schemas/merge_plan_schema.py`
    - Attempt `json.loads(raw_json)` — on `JSONDecodeError`, return list with parse error message
    - Attempt `MergePlan.model_validate(data)` — on success, return MergePlan instance
    - On `ValidationError`, return list of `"{field_path}: {msg}"` strings suitable for retry prompt injection
    - _Requirements: 3.3, 3.4, 6.1, 6.3_

- [x] 5. Implement the MergePlan Generator orchestrator
  - [x] 5.1 Implement `MergePlanGenerator` class in `acquirekit/agent/tools/merge_plan.py`
    - `__init__` accepts `SessionManager`, `model_id` (default `anthropic.claude-sonnet-4-20250514`), `region`
    - Define `MergePlanRequest` and `MergePlanResult` Pydantic models as documented in design
    - Define error hierarchy: `MergePlanError` (base), `MergePlanGenerationError`, `InputValidationError`
    - _Requirements: 3.1, 3.8_

  - [x] 5.2 Implement `generate()` method — the invoke-validate-retry loop
    - Validate `EnvironmentInventory` and `ConflictReport` via Pydantic — raise `InputValidationError` with field path on failure (no Bedrock call)
    - If `SecurityScorecard` provided but invalid, log warning and proceed without it (graceful degradation)
    - Assemble base prompt via `PromptAssembler.assemble()`
    - Loop up to 3 attempts: invoke Bedrock → validate response → on failure inject error feedback via `assemble_retry()`
    - On `ThrottlingException`: exponential backoff (2^attempt + jitter), does NOT consume an attempt
    - On `ModelErrorException`, `ServiceException`, timeout: counts as failed attempt
    - Log each retry attempt with attempt number, error type, and feedback summary (never log full prompt/response)
    - On all attempts exhausted: raise `MergePlanGenerationError` with last errors, attempts count, raw response
    - On success: produce outputs via `GraphRenderer` and `MergePlanRenderer`
    - Never call any AWS API other than `bedrock:InvokeModel`
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 10.1, 10.2, 10.3, 10.4, 10.5, 10.6, 10.7, 12.1, 12.4, 12.5_

  - [x]* 5.3 Write property test for dependency referential integrity
    - **Property 1: Dependency referential integrity**
    - **Validates: Requirements 4.11, 6.1, 11.1**
    - Generate valid MergePlan instances; assert every task_id in any dependencies list exists as a defined task; assert invalid references raise `ValidationError`
    - hypothesis, min 100 iterations; tag `# Feature: merge-plan-generation, Property 1`

  - [x]* 5.4 Write property test for quick win consistency
    - **Property 2: Quick win consistency**
    - **Validates: Requirements 4.7, 4.12, 5.5, 11.2**
    - Generate valid MergePlan instances; assert every task_id in quick_wins corresponds to a task with `is_quick_win=True` and `effort_hours <= 8`; assert violations raise `ValidationError`
    - hypothesis, min 100 iterations; tag `# Feature: merge-plan-generation, Property 2`

  - [x]* 5.5 Write property test for topological dependency ordering
    - **Property 4: Topological dependency ordering**
    - **Validates: Requirements 6.2, 11.4**
    - Generate valid MergePlan instances; assert every dependency reference points to a task in an earlier or equal phase; assert backward references raise `ValidationError`
    - hypothesis, min 100 iterations; tag `# Feature: merge-plan-generation, Property 4`

- [x] 6. Checkpoint - orchestrator and retry loop complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 7. Implement the Graph Renderer
  - [x] 7.1 Implement `GraphRenderer` class in `acquirekit/agent/tools/merge_plan.py`
    - `build_graph()`: create networkx DiGraph — one node per PlanTask (identified by task_id) with attributes `owner`, `effort_hours`, `phase_number`, `is_quick_win`; one directed edge per dependency `(dep_task_id → dependent_task_id)`
    - Handle zero-dependency plans: graph has all nodes and zero edges
    - Use networkx >= 3.0 for all graph operations
    - _Requirements: 7.1, 7.2, 7.5, 7.7_

  - [x] 7.2 Implement `export_mermaid()` method
    - Group nodes into subgraphs by phase_number
    - Color-code/label nodes by phase number
    - Highlight quick-win nodes with stadium shape (`[["label"]]`)
    - Output format: `flowchart TD` with subgraphs per phase and edges below
    - _Requirements: 7.3, 7.6_

  - [x] 7.3 Implement `export_dot()` method
    - Group nodes into clusters by phase_number
    - Node shapes indicate owner type; colors indicate phase
    - Output valid DOT format string for Graphviz rendering
    - _Requirements: 7.4, 7.6_

- [x] 8. Implement the Report Renderer and Markdown template
  - [x] 8.1 Implement the Jinja2 template at `acquirekit/outputs/templates/merge_plan_template.md`
    - Executive summary section: total phases, total duration, total tasks, quick win count
    - Dependency graph section: embedded Mermaid diagram
    - Phase details: tasks with owner, effort, priority, dependencies listed per phase in execution order
    - Quick wins section: all tasks flagged as is_quick_win with descriptions, owners, effort
    - Risk factors and success criteria per phase
    - _Requirements: 8.2, 8.3, 8.4, 8.5, 8.6, 8.7_

  - [x] 8.2 Implement `MergePlanRenderer` class in `acquirekit/agent/tools/merge_plan.py`
    - `write_json()`: serialize via `model_dump_json(indent=2)` and write to path
    - `write_markdown()`: render `merge_plan_template.md` via Jinja2 with plan data + mermaid diagram string
    - Write JSON, Markdown, Mermaid (.mmd), and DOT (.dot) files to configured output directory
    - _Requirements: 8.1, 8.2, 8.3_

- [x] 9. Implement the CLI entry point
  - [x] 9.1 Add `__main__` entry point and `cli_main()` to `acquirekit/agent/tools/merge_plan.py`
    - Accept `--inventory` (required): path to EnvironmentInventory JSON
    - Accept `--conflicts` (required): path to ConflictReport JSON
    - Accept `--scorecard` (optional): path to SecurityScorecard JSON
    - Accept `--output-dir` (optional): output directory, defaults to `ACQUIREKIT_OUTPUT_PATH` env var
    - Validate file existence — exit with non-zero code and descriptive error for missing files
    - Load and validate each input against its Pydantic schema
    - Run `MergePlanGenerator.generate()` and write all outputs
    - Print summary to stdout: phases, tasks, quick wins, output file paths
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6_

- [x] 10. Checkpoint - full pipeline wired end-to-end
  - Ensure all tests pass, ask the user if questions arise.

- [x] 11. Write unit tests for core components
  - [x]* 11.1 Write unit tests for input validation behavior
    - Invalid EnvironmentInventory → `InputValidationError` with field path, no Bedrock call (Req 1.2)
    - Invalid ConflictReport → `InputValidationError` with field path, no Bedrock call (Req 1.3)
    - Invalid SecurityScorecard → log warning, proceed without it (Req 1.6)
    - Missing SecurityScorecard → proceed without degradation (Req 1.5)
    - _Requirements: 1.1, 1.2, 1.3, 1.5, 1.6_

  - [x]* 11.2 Write unit tests for prompt assembly
    - Assert determinism: same inputs → same prompt string (Req 2.7)
    - Assert prompt contains inventory summary fields (resource count, types, regions, VPCs, IAM roles)
    - Assert prompt contains conflict summary fields (total, by type, by severity, descriptions)
    - Assert prompt contains MergePlan JSON schema spec (Req 2.5)
    - Assert prompt contains prioritization rules (Req 2.6)
    - Assert prompt does NOT contain credentials or secrets (Req 12.2)
    - _Requirements: 2.1, 2.2, 2.3, 2.5, 2.6, 2.7, 12.2_

  - [x]* 11.3 Write unit tests for retry mechanism
    - Mock Bedrock to return invalid JSON → verify retry with parse error feedback
    - Mock Bedrock to return valid JSON failing Pydantic → verify retry with validation errors
    - Mock Bedrock to fail all 3 attempts → verify `MergePlanGenerationError` raised with correct details
    - Mock `ThrottlingException` → verify exponential backoff, does NOT consume an attempt
    - Mock `ServiceException`/timeout → verify counts as failed attempt
    - _Requirements: 3.3, 3.4, 3.5, 3.6, 3.7, 10.3, 10.4, 10.5, 10.7_

  - [x]* 11.4 Write unit tests for graph renderer
    - Valid plan with dependencies → correct node count, edge count, node attributes
    - Zero-dependency plan → all nodes, zero edges (Req 7.5)
    - Mermaid output contains phase subgraphs and edge declarations
    - DOT output contains cluster definitions and valid DOT syntax
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6_

  - [x]* 11.5 Write unit tests for fault tolerance edge cases
    - Zero conflicts → valid plan focused on operational improvements (Req 10.1)
    - Zero resources → valid plan with single phase recommending re-discovery (Req 10.2)
    - _Requirements: 10.1, 10.2_

  - [x]* 11.6 Write unit tests for CLI argument handling
    - Missing required file → non-zero exit code + descriptive error (Req 9.6)
    - Valid inputs → summary printed to stdout (Req 9.5)
    - `--output-dir` flag → outputs written to specified directory (Req 9.3)
    - No `--output-dir` → uses `ACQUIREKIT_OUTPUT_PATH` env var (Req 9.4)
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6_

- [x] 12. Final checkpoint - full feature complete
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional test sub-tasks and can be skipped for a faster MVP, but the 7 property tests are the core correctness guarantees for the MergePlan schema invariants.
- Each task references specific requirements clauses (EARS-formatted) for traceability.
- The 7 correctness properties from the design each map to exactly one property-based test sub-task: Properties 1, 2, 4, 5 validate structural invariants enforced by the model_validator; Properties 3, 6, 7 validate aggregate/bounds constraints.
- Property tests use **hypothesis** (min 100 iterations) and carry a `# Feature: merge-plan-generation, Property N` tag comment.
- Unit tests use **pytest** with **moto** for Bedrock mocking where needed.
- The existing draft prompt at `acquirekit/agent/prompts/merge_plan_prompt.txt` needs updating (task 3.3) to include schema spec and retry feedback injection points.
- Checkpoints (tasks 2, 6, 10, 12) ensure incremental validation at each major milestone.
- The module never modifies any AWS resource — its only external call is `bedrock:InvokeModel`.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "1.3", "1.4", "1.5", "3.1", "4.1"] },
    { "id": 2, "tasks": ["3.2", "3.3", "5.1"] },
    { "id": 3, "tasks": ["5.2"] },
    { "id": 4, "tasks": ["5.3", "5.4", "5.5", "7.1", "8.1"] },
    { "id": 5, "tasks": ["7.2", "7.3", "8.2"] },
    { "id": 6, "tasks": ["9.1"] },
    { "id": 7, "tasks": ["11.1", "11.2", "11.3", "11.4", "11.5", "11.6"] }
  ]
}
```
