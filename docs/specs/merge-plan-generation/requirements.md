# Requirements Document

## Introduction

Module 4 (Merge Plan Generation) is the second Phase 2 deliverable for AcquireKit. It synthesizes findings from Modules 1-3 — the EnvironmentInventory, ConflictReport, and optionally the SecurityScorecard — into a phased integration roadmap using Claude Sonnet on Amazon Bedrock. The output is a typed `MergePlan` Pydantic model that captures phases, tasks with dependencies, ownership assignments, effort estimates, risk factors, and success criteria. The module also produces a dependency graph visualization (Mermaid/DOT) via networkx and renders the plan as both JSON and Markdown.

Module 4 is strictly read-only: it never modifies any AWS resource. Its only external call is `bedrock:InvokeModel` to generate the integration plan via Claude.

## Glossary

- **MergePlan_Generator**: The top-level orchestrator class in `acquirekit/agent/tools/merge_plan.py` that coordinates input assembly, Claude invocation, response validation, and output production.
- **MergePlan**: The Pydantic v2 output model defined in `acquirekit/outputs/schemas/merge_plan_schema.py` that carries the phased integration roadmap.
- **Phase**: A time-bounded unit of work within the MergePlan, targeting 1-2 weeks of effort, containing a name, objectives, tasks, estimated duration, risk factors, and success criteria.
- **PlanTask**: A single actionable work item within a Phase, carrying a description, owner assignment, effort estimate, dependency references, and priority classification.
- **EnvironmentInventory**: The Pydantic v2 input model produced by Module 1 Discovery, carrying all resources, VPC summaries, IAM role summaries, and metadata for the acquired account.
- **ConflictReport**: The Pydantic v2 input model produced by Module 3, carrying all detected integration conflicts with severity ratings and recommended resolutions.
- **SecurityScorecard**: The optional Pydantic v2 input model produced by Module 2, carrying security posture findings, gap assessments, and compliance ratings.
- **Prompt_Assembler**: The component that combines the Jinja2 prompt template at `acquirekit/agent/prompts/merge_plan_prompt.txt` with summarized input data to produce the Claude prompt.
- **Schema_Validator**: The component that validates Claude's JSON response against the MergePlan Pydantic model and provides structured error feedback on parse failure.
- **Graph_Renderer**: The component that uses networkx to build a task dependency graph from the MergePlan and exports it as a Mermaid diagram or DOT format.
- **Report_Renderer**: The component that serializes the MergePlan to JSON and renders it to Markdown via the Jinja2 template at `acquirekit/outputs/templates/merge_plan_template.md`.
- **Severity**: The shared enum (CRITICAL, HIGH, MEDIUM, LOW, INFO) used across AcquireKit modules for rating severity of findings.
- **Quick_Win**: A task classified as requiring less than 1 day of effort while delivering high integration impact.
- **Owner**: The team assignment for a task: acquired team, parent team, or both (joint ownership).

## Requirements

### Requirement 1: Input Consumption and Validation

**User Story:** As an operator running a merge plan generation, I want the module to validate all inputs before invoking Claude, so that I receive clear error messages for malformed data rather than wasted Bedrock API calls.

#### Acceptance Criteria

1. WHEN the MergePlan_Generator receives an EnvironmentInventory and a ConflictReport, THE MergePlan_Generator SHALL validate that both conform to their respective Pydantic schemas before proceeding.
2. IF the EnvironmentInventory fails Pydantic validation, THEN THE MergePlan_Generator SHALL raise a descriptive error including the field path and validation message without calling Bedrock.
3. IF the ConflictReport fails Pydantic validation, THEN THE MergePlan_Generator SHALL raise a descriptive error including the field path and validation message without calling Bedrock.
4. WHEN the MergePlan_Generator receives a SecurityScorecard input, THE MergePlan_Generator SHALL validate it against its Pydantic schema and use it to enrich plan prioritization.
5. IF the SecurityScorecard is not provided, THEN THE MergePlan_Generator SHALL proceed with plan generation using only the EnvironmentInventory and ConflictReport without degradation in output structure.
6. IF the SecurityScorecard fails Pydantic validation, THEN THE MergePlan_Generator SHALL log a warning and proceed without the scorecard rather than aborting plan generation.
7. THE MergePlan_Generator SHALL accept the EnvironmentInventory and ConflictReport as required inputs and the SecurityScorecard as an optional input.

### Requirement 2: Prompt Assembly

**User Story:** As an operator generating a merge plan, I want the module to compose a well-structured prompt from the assessment data, so that Claude receives sufficient context to produce an accurate integration roadmap.

#### Acceptance Criteria

1. WHEN assembling the prompt, THE Prompt_Assembler SHALL load the Jinja2 template from `acquirekit/agent/prompts/merge_plan_prompt.txt` and populate its template variables with summarized input data.
2. WHEN assembling the prompt, THE Prompt_Assembler SHALL include a summary of the EnvironmentInventory covering total resource count, resource types, regions, VPC count, and IAM role count.
3. WHEN assembling the prompt, THE Prompt_Assembler SHALL include a summary of the ConflictReport covering total conflicts, conflicts by type, conflicts by severity, and the full list of conflict descriptions with their recommended resolutions.
4. WHEN a SecurityScorecard is provided, THE Prompt_Assembler SHALL include a summary of security gaps, compliance findings, and their severity ratings in the prompt.
5. WHEN assembling the prompt, THE Prompt_Assembler SHALL include the MergePlan JSON schema specification so Claude can produce output conforming to the expected structure.
6. WHEN assembling the prompt, THE Prompt_Assembler SHALL include the prioritization rules: (1) security-critical gaps, (2) blocking conflicts, (3) compliance requirements, (4) operational efficiency.
7. THE Prompt_Assembler SHALL produce a prompt that is deterministic for the same set of inputs (same inventory, conflict report, and scorecard produce the same prompt string).

### Requirement 3: Claude Integration via Bedrock

**User Story:** As an operator generating a merge plan, I want the module to invoke Claude Sonnet on Bedrock reliably, so that I receive a structured integration roadmap even when transient errors occur.

#### Acceptance Criteria

1. WHEN invoking Claude, THE MergePlan_Generator SHALL call `bedrock:InvokeModel` with model ID `anthropic.claude-sonnet-4-20250514` in the configured AWS region.
2. WHEN invoking Claude, THE MergePlan_Generator SHALL pass the assembled prompt as a user message and instruct Claude to respond with valid JSON conforming to the MergePlan schema.
3. IF Claude's response cannot be parsed as valid JSON, THEN THE MergePlan_Generator SHALL retry the invocation with the parse error message injected into the prompt as feedback.
4. IF Claude's response is valid JSON but fails MergePlan Pydantic validation, THEN THE MergePlan_Generator SHALL retry the invocation with the Pydantic validation errors injected into the prompt as feedback.
5. THE MergePlan_Generator SHALL retry up to 2 times (3 total attempts), injecting increasingly explicit error feedback with each retry.
6. IF all 3 attempts fail to produce a valid MergePlan, THEN THE MergePlan_Generator SHALL raise a clear error describing the last validation failure, the number of attempts exhausted, and the raw response from the final attempt.
7. THE MergePlan_Generator SHALL not provide any degraded or partial fallback output when all retries are exhausted.
8. WHEN invoking Bedrock, THE MergePlan_Generator SHALL use the credentials of the Lambda execution role (via the common session manager in `acquirekit/agent/session.py`).

### Requirement 4: MergePlan Output Schema

**User Story:** As a downstream consumer (Module 5 Tracker and CLI users), I want the MergePlan to be a well-defined Pydantic model with consistent structure, so that I can reliably parse and act on the integration roadmap programmatically.

#### Acceptance Criteria

1. THE MergePlan SHALL include a `schema_version` field with a string value of `"1.0"`.
2. THE MergePlan SHALL include the acquired account's `account_id` (12-digit string) and the parent account's `account_id` (12-digit string).
3. THE MergePlan SHALL include a `generated_at` field recording when the plan was generated (UTC datetime, ISO 8601).
4. THE MergePlan SHALL include a `phases` field containing a list of Phase objects ordered by execution sequence.
5. THE Phase model SHALL include fields: `phase_number` (integer, 1-indexed), `name` (human-readable string), `objectives` (list of strings), `estimated_duration_weeks` (float, between 1.0 and 2.0 inclusive), `tasks` (list of PlanTask), `risk_factors` (list of strings), and `success_criteria` (list of strings).
6. THE PlanTask model SHALL include fields: `task_id` (string, unique within the plan), `description` (string), `owner` (enum: acquired_team, parent_team, both), `effort_hours` (float, greater than 0), `priority` (enum: critical, high, medium, low), `dependencies` (list of task_id strings referencing other tasks), and `is_quick_win` (boolean).
7. THE MergePlan SHALL include a `quick_wins` field containing a list of task_id strings identifying tasks that are flagged as quick wins (less than 8 hours effort and high impact).
8. THE MergePlan SHALL include a `total_estimated_weeks` field with the sum of all phase durations.
9. THE MergePlan SHALL include a `metadata` field carrying `source_inventory_account_id`, `source_conflict_count`, `source_scorecard_available` (boolean), and `model_id` (the Bedrock model used).
10. WHEN a MergePlan is serialized to JSON and then deserialized back to a MergePlan, THE MergePlan SHALL produce an equivalent object (round-trip property).
11. THE MergePlan SHALL validate via a Pydantic model_validator that every task_id referenced in any `dependencies` list exists as a `task_id` within the plan.
12. THE MergePlan SHALL validate via a Pydantic model_validator that every task_id in the `quick_wins` list corresponds to a PlanTask where `is_quick_win` is True.

### Requirement 5: Prioritization Logic

**User Story:** As an operator presenting a merge plan to a customer, I want tasks prioritized according to a consistent ruleset, so that security-critical and blocking issues are addressed first.

#### Acceptance Criteria

1. WHEN generating the plan, THE MergePlan_Generator SHALL instruct Claude to place tasks addressing security-critical gaps (from SecurityScorecard or CRITICAL-severity conflicts) in the earliest phases.
2. WHEN generating the plan, THE MergePlan_Generator SHALL instruct Claude to place tasks addressing blocking conflicts (CRITICAL or HIGH severity conflicts that prevent integration) in phases before operational improvements.
3. WHEN generating the plan, THE MergePlan_Generator SHALL instruct Claude to place compliance-required tasks before operational efficiency improvements.
4. WHEN generating the plan, THE MergePlan_Generator SHALL instruct Claude to place operational efficiency improvements in later phases after all critical and high-severity items are addressed.
5. WHEN a task requires less than 8 hours of effort and addresses a HIGH or CRITICAL finding, THE MergePlan_Generator SHALL flag the task as a quick win with `is_quick_win` set to True.
6. THE MergePlan_Generator SHALL ensure that quick win tasks appear in the earliest feasible phase given their dependency constraints.

### Requirement 6: Task Dependency Management

**User Story:** As an operator executing a merge plan, I want task dependencies clearly identified, so that my team does not start work that is blocked by incomplete prerequisites.

#### Acceptance Criteria

1. WHEN Claude produces a MergePlan, THE Schema_Validator SHALL verify that every `task_id` referenced in a `dependencies` list exists as a defined task within the plan.
2. WHEN a PlanTask references dependencies, those referenced tasks SHALL appear in an earlier or equal phase number relative to the dependent task.
3. IF Claude produces a plan where a task depends on a task in a later phase, THEN THE Schema_Validator SHALL flag this as a validation error and trigger a retry with feedback explaining the dependency ordering violation.
4. THE MergePlan_Generator SHALL not use networkx for enforcing or validating dependency ordering on Claude's output (networkx is used for visualization only).

### Requirement 7: Dependency Graph Visualization

**User Story:** As an operator presenting the merge plan to a customer, I want a visual dependency graph alongside the written plan, so that stakeholders can quickly understand task relationships and critical paths.

#### Acceptance Criteria

1. WHEN a valid MergePlan is produced, THE Graph_Renderer SHALL build a directed graph using networkx where each node is a PlanTask (identified by task_id) and each edge represents a dependency relationship.
2. WHEN building the graph, THE Graph_Renderer SHALL annotate each node with the task's owner, effort_hours, and phase_number as node attributes.
3. THE Graph_Renderer SHALL export the dependency graph as a Mermaid diagram string suitable for embedding in the Markdown report.
4. THE Graph_Renderer SHALL export the dependency graph as a DOT format string suitable for rendering with Graphviz.
5. IF the MergePlan contains zero dependencies between tasks, THEN THE Graph_Renderer SHALL produce a graph with all nodes and zero edges.
6. THE Graph_Renderer SHALL color-code or label nodes by phase number in the exported diagrams.
7. THE Graph_Renderer SHALL use networkx version 3.0 or later for all graph operations.

### Requirement 8: Report Rendering

**User Story:** As an operator delivering findings to a customer, I want the merge plan rendered as both machine-readable JSON and human-readable Markdown, so that I can share it with both technical teams and leadership.

#### Acceptance Criteria

1. WHEN the MergePlan_Generator produces a valid MergePlan, THE Report_Renderer SHALL serialize the MergePlan to JSON using `model_dump_json(indent=2)` and write it to the configured output path.
2. WHEN the MergePlan_Generator produces a valid MergePlan, THE Report_Renderer SHALL render the MergePlan to Markdown using the Jinja2 template at `acquirekit/outputs/templates/merge_plan_template.md`.
3. THE Report_Renderer SHALL organize the Markdown report with phases in execution order, each phase listing its tasks with owner, effort, dependencies, and priority.
4. THE Report_Renderer SHALL include an executive summary section showing total phases, total estimated duration, total tasks, and quick win count.
5. THE Report_Renderer SHALL include the Mermaid dependency graph diagram embedded in the Markdown report.
6. THE Report_Renderer SHALL include a quick wins section listing all tasks flagged as `is_quick_win` with their descriptions, owners, and effort estimates.
7. THE Report_Renderer SHALL include risk factors and success criteria for each phase in the Markdown report.

### Requirement 9: CLI Integration

**User Story:** As an operator running assessments locally, I want to invoke Module 4 from the command line with file paths to previously generated outputs, so that I can iterate on merge plans without re-running the full pipeline.

#### Acceptance Criteria

1. WHEN invoked via `python -m acquirekit.agent.tools.merge_plan`, THE MergePlan_Generator SHALL accept command-line arguments for the paths to the EnvironmentInventory JSON, ConflictReport JSON, and optionally the SecurityScorecard JSON.
2. WHEN invoked via CLI, THE MergePlan_Generator SHALL load and validate each input file against its respective Pydantic schema.
3. WHEN invoked via CLI with a `--output-dir` argument, THE MergePlan_Generator SHALL write the JSON output, Markdown report, and dependency graph files to the specified directory.
4. IF the `--output-dir` argument is not provided, THEN THE MergePlan_Generator SHALL write outputs to the path configured in the `ACQUIREKIT_OUTPUT_PATH` environment variable.
5. WHEN invoked via CLI, THE MergePlan_Generator SHALL print a summary to stdout showing the number of phases generated, total tasks, quick wins identified, and output file paths.
6. IF a required input file does not exist, THEN THE MergePlan_Generator SHALL exit with a non-zero exit code and print a descriptive error message including the missing file path.

### Requirement 10: Fault Tolerance

**User Story:** As an operator running the tool against production assessment data, I want the module to handle edge cases gracefully, so that unusual inventory shapes do not crash the plan generation.

#### Acceptance Criteria

1. IF the ConflictReport contains zero conflicts, THEN THE MergePlan_Generator SHALL produce a valid MergePlan focused on operational improvements and best-practice adoption rather than conflict remediation.
2. IF the EnvironmentInventory contains zero resources, THEN THE MergePlan_Generator SHALL produce a valid MergePlan with a single phase noting that no resources were discovered and recommending re-running discovery.
3. IF a Bedrock API call returns a throttling error (ThrottlingException), THEN THE MergePlan_Generator SHALL wait with exponential backoff before the next retry attempt.
4. IF a Bedrock API call returns a service error (ModelErrorException, ServiceException), THEN THE MergePlan_Generator SHALL count it as a failed attempt toward the 3-attempt maximum.
5. IF a Bedrock API call times out, THEN THE MergePlan_Generator SHALL count it as a failed attempt toward the 3-attempt maximum.
6. THE MergePlan_Generator SHALL never call any AWS API other than `bedrock:InvokeModel` — all other analysis operates on the in-memory Pydantic models provided as input.
7. THE MergePlan_Generator SHALL log each retry attempt with the attempt number, error type, and a summary of the feedback injected.

### Requirement 11: Correctness Properties

**User Story:** As a developer writing property-based tests, I want clearly defined invariants on the MergePlan output, so that I can verify structural correctness regardless of Claude's specific plan content.

#### Acceptance Criteria

1. FOR ALL valid MergePlan outputs, every `task_id` referenced in any `dependencies` list SHALL exist as a `task_id` of a PlanTask within the same MergePlan (referential integrity).
2. FOR ALL valid MergePlan outputs, every `task_id` in the `quick_wins` list SHALL correspond to a PlanTask where `is_quick_win` is True and `effort_hours` is less than or equal to 8 (quick win consistency).
3. FOR ALL valid MergePlan outputs, `total_estimated_weeks` SHALL equal the sum of `estimated_duration_weeks` across all phases (aggregate consistency).
4. FOR ALL valid MergePlan outputs, every PlanTask with a non-empty `dependencies` list SHALL have all referenced tasks in an earlier or equal phase (topological ordering).
5. FOR ALL valid MergePlan outputs, the set of all `task_id` values across all phases SHALL contain no duplicates (uniqueness).
6. FOR ALL valid MergePlan outputs, serializing to JSON and deserializing back SHALL produce an equivalent MergePlan object (round-trip property).
7. FOR ALL valid MergePlan outputs, each Phase SHALL have `estimated_duration_weeks` between 1.0 and 2.0 inclusive (phase duration bounds).

### Requirement 12: Security and Data Handling

**User Story:** As a customer whose account data is being assessed, I want assurance that the merge plan module handles my data safely, so that sensitive information is not leaked or persisted beyond the assessment.

#### Acceptance Criteria

1. THE MergePlan_Generator SHALL not log or persist the full Claude prompt or response beyond the current execution context.
2. THE MergePlan_Generator SHALL not include raw AWS credentials, secret ARNs, or access keys in the prompt sent to Claude.
3. THE MergePlan_Generator SHALL not embed account-specific secrets in the MergePlan output — only account IDs, resource IDs, and structural metadata.
4. WHEN invoking Bedrock, THE MergePlan_Generator SHALL use temporary STS credentials from the session manager that expire within 1 hour.
5. THE MergePlan_Generator SHALL not make outbound network calls to any endpoint other than the Bedrock service endpoint in the configured region.
