# Requirements Document

## Introduction

Module 5 (Integration Tracker) is the Phase 3 deliverable for AcquireKit. It consumes a `MergePlan` produced by Module 4 and monitors the progress of integration tasks by querying AWS Config rule compliance status in the acquired account. The tracker maps each plan task to expected AWS Config rule evaluations, polls for compliance state changes, determines task status (NOT_STARTED, IN_PROGRESS, COMPLETED, BLOCKED), tracks planned versus actual completion dates, and identifies blockers caused by unmet dependencies.

The output is a typed `TrackerStatus` Pydantic model rendered as both JSON and a Markdown dashboard via Jinja2 template — consistent with the dual-output pattern used by Modules 1–4. The tracker supports periodic re-polling and can be invoked multiple times against the same plan to produce an updated status snapshot each time.

Module 5 is strictly read-only: it queries AWS Config for compliance evaluations but never modifies any AWS resource, Config rule, or compliance state.

## Glossary

- **Integration_Tracker**: The top-level orchestrator class in `acquirekit/agent/tools/tracker.py` that coordinates plan loading, AWS Config polling, status determination, and output production.
- **TrackerStatus**: The Pydantic v2 output model that carries the current status of all tasks in the MergePlan, overall progress metrics, blockers, and a timestamp indicating when the poll occurred.
- **MergePlan**: The Pydantic v2 input model produced by Module 4, carrying phases, tasks with dependencies, ownership assignments, effort estimates, and success criteria. Module 5 consumes the subset of fields: task_id, description, owner, priority, dependencies, and phase information.
- **PlanTask**: A single actionable work item within the MergePlan Phase, carrying a task_id, description, owner, effort_hours, priority, dependencies, and is_quick_win flag.
- **TaskStatus**: An enum representing the current state of a tracked task: NOT_STARTED, IN_PROGRESS, COMPLETED, BLOCKED.
- **TaskProgress**: A per-task status record carrying the task_id, current TaskStatus, mapped Config rule names, compliance evaluation results, planned completion date, actual completion date (when COMPLETED), and blocker information.
- **Config_Poller**: The component responsible for querying AWS Config compliance evaluations for rules mapped to plan tasks, using the common STS session manager for cross-account read-only access.
- **Task_Mapper**: The component responsible for mapping MergePlan tasks to their expected AWS Config rule names based on task type, target resource, and a configurable mapping table.
- **Status_Resolver**: The component responsible for determining TaskStatus from compliance evaluation results and dependency states.
- **Blocker_Detector**: The component responsible for identifying tasks that are BLOCKED because their dependency tasks have not reached COMPLETED status.
- **Dashboard_Renderer**: The component that serializes TrackerStatus to JSON and renders it to a Markdown dashboard via a Jinja2 template.
- **SessionManager**: The common STS AssumeRole session manager in `acquirekit/agent/session.py` used for cross-account read-only access to the acquired account's AWS Config.
- **Severity**: The shared enum (CRITICAL, HIGH, MEDIUM, LOW, INFO) used across AcquireKit modules.
- **Compliance_Status**: AWS Config rule evaluation result states: COMPLIANT, NON_COMPLIANT, NOT_APPLICABLE, INSUFFICIENT_DATA.

## Requirements

### Requirement 1: MergePlan Input Consumption

**User Story:** As an operator tracking integration progress, I want the tracker to load and validate a MergePlan before polling, so that I receive clear errors for malformed plans rather than confusing downstream failures.

#### Acceptance Criteria

1. WHEN the Integration_Tracker receives a MergePlan file path, THE Integration_Tracker SHALL load the JSON file and validate it against the MergePlan Pydantic schema before proceeding.
2. IF the MergePlan JSON file does not exist or is unreadable, THEN THE Integration_Tracker SHALL raise a descriptive error including the file path and the OS-level error message.
3. IF the MergePlan fails Pydantic validation, THEN THE Integration_Tracker SHALL raise a descriptive error including the field path and validation message.
4. WHEN loading a valid MergePlan, THE Integration_Tracker SHALL extract the task subset required for tracking: task_id, description, owner, priority, dependencies, and the parent phase number.
5. WHEN a MergePlan contains zero tasks across all phases, THE Integration_Tracker SHALL produce a valid TrackerStatus with zero TaskProgress entries and overall progress of 0%.
6. THE Integration_Tracker SHALL accept MergePlan files produced by Module 4 without requiring any manual transformation or schema adaptation.

### Requirement 2: Task-to-Config-Rule Mapping

**User Story:** As an operator configuring the tracker, I want plan tasks automatically mapped to relevant AWS Config rules, so that the tracker can detect completion without manual rule assignment for each task.

#### Acceptance Criteria

1. WHEN processing a MergePlan, THE Task_Mapper SHALL map each PlanTask to zero or more AWS Config rule names based on the task description keywords and target resource type.
2. THE Task_Mapper SHALL use a configurable mapping table (JSON or Python dict) that associates task keywords and resource types to expected Config rule names.
3. WHEN a PlanTask maps to zero Config rules, THE Task_Mapper SHALL mark the task as not automatically trackable and assign it a default status of NOT_STARTED until manually overridden.
4. WHEN a PlanTask maps to one or more Config rules, THE Task_Mapper SHALL record all mapped rule names in the TaskProgress entry for that task.
5. THE Task_Mapper SHALL support mapping keywords including but not limited to: security group tightening, IAM policy scoping, encryption enablement, VPC peering, CIDR re-addressing, tagging compliance, and logging enablement.
6. IF the configurable mapping table file is missing or malformed, THEN THE Task_Mapper SHALL fall back to a built-in default mapping and log a warning indicating the fallback.

### Requirement 3: AWS Config Compliance Polling

**User Story:** As an operator monitoring integration progress, I want the tracker to query AWS Config for compliance evaluations of mapped rules, so that task completion is detected from real AWS state rather than manual status updates.

#### Acceptance Criteria

1. WHEN polling for task status, THE Config_Poller SHALL call `config:GetComplianceDetailsByConfigRule` for each mapped Config rule name in the acquired account.
2. WHEN polling, THE Config_Poller SHALL use the common SessionManager from `acquirekit/agent/session.py` to obtain cross-account read-only credentials for the acquired account.
3. WHEN a Config rule evaluation returns COMPLIANT for all resources in scope, THE Config_Poller SHALL report that rule as satisfied.
4. WHEN a Config rule evaluation returns NON_COMPLIANT for one or more resources, THE Config_Poller SHALL report that rule as not yet satisfied and include the non-compliant resource identifiers.
5. WHEN a Config rule evaluation returns INSUFFICIENT_DATA, THE Config_Poller SHALL treat the rule as not yet evaluable and report the status as IN_PROGRESS.
6. WHEN a Config rule evaluation returns NOT_APPLICABLE, THE Config_Poller SHALL treat the rule as satisfied (the resource type is not present, so the compliance check does not apply).
7. THE Config_Poller SHALL paginate through all evaluation results using the NextToken mechanism when results exceed a single page.
8. THE Config_Poller SHALL apply the standard retry configuration (mode=standard, max_attempts=5) to all AWS Config API calls via the SessionManager client.

### Requirement 4: Task Status Determination

**User Story:** As an operator reviewing the integration dashboard, I want each task to have a clear, deterministic status derived from Config compliance and dependency state, so that progress is objective and auditable.

#### Acceptance Criteria

1. WHEN all Config rules mapped to a task evaluate as satisfied (COMPLIANT or NOT_APPLICABLE), THE Status_Resolver SHALL assign TaskStatus COMPLETED to that task.
2. WHEN at least one Config rule mapped to a task evaluates as NON_COMPLIANT and the task has no unmet dependencies, THE Status_Resolver SHALL assign TaskStatus IN_PROGRESS to that task.
3. WHEN a task has unmet dependencies (dependency tasks not yet COMPLETED) and the task itself has not started, THE Status_Resolver SHALL assign TaskStatus BLOCKED to that task.
4. WHEN a task has zero mapped Config rules and has not been manually marked, THE Status_Resolver SHALL assign TaskStatus NOT_STARTED to that task.
5. WHEN a task transitions from IN_PROGRESS to COMPLETED, THE Status_Resolver SHALL record the current UTC timestamp as the actual completion date.
6. THE Status_Resolver SHALL determine status deterministically: the same MergePlan and Config compliance state always produce the same TaskStatus assignments.
7. WHEN a task has INSUFFICIENT_DATA for all its mapped Config rules, THE Status_Resolver SHALL assign TaskStatus IN_PROGRESS rather than NOT_STARTED, indicating the rules exist but evaluations are pending.

### Requirement 5: Blocker Detection

**User Story:** As an operator managing the integration timeline, I want the tracker to identify blocked tasks and explain what is blocking them, so that I can escalate or re-sequence work to unblock progress.

#### Acceptance Criteria

1. WHEN a task has dependencies that are not in COMPLETED status, THE Blocker_Detector SHALL mark the task as BLOCKED and record which dependency task_ids are unmet.
2. WHEN a task is BLOCKED, THE Blocker_Detector SHALL include the current status of each blocking dependency in the TaskProgress blocker information.
3. WHEN all dependencies of a previously BLOCKED task reach COMPLETED status, THE Blocker_Detector SHALL remove the BLOCKED status and allow the Status_Resolver to re-evaluate based on Config compliance.
4. WHEN a circular dependency is detected among tasks in the MergePlan, THE Blocker_Detector SHALL log a warning and mark all tasks in the cycle as BLOCKED with a description indicating a circular dependency exists.
5. THE Blocker_Detector SHALL evaluate blockers before the Status_Resolver assigns final status, so that dependency-blocked tasks are never marked IN_PROGRESS or COMPLETED.
6. WHEN producing the TrackerStatus, THE Integration_Tracker SHALL include a top-level `blockers` list summarizing all currently blocked tasks with their blocking reasons.

### Requirement 6: TrackerStatus Output Schema

**User Story:** As a downstream consumer (CLI, dashboard, or future automation), I want the TrackerStatus to be a well-defined Pydantic model with consistent structure, so that I can reliably parse and display integration progress.

#### Acceptance Criteria

1. THE TrackerStatus SHALL include a `schema_version` field with a string value of `"1.0"`.
2. THE TrackerStatus SHALL include a `plan_id` field referencing the source MergePlan (derived from the plan's account_id and generated_at timestamp).
3. THE TrackerStatus SHALL include a `polled_at` field recording when the status poll occurred (UTC datetime, ISO 8601).
4. THE TrackerStatus SHALL include a `task_progress` field containing a list of TaskProgress objects, one per task in the MergePlan.
5. THE TrackerStatus SHALL include a `summary` object containing `total_tasks` (integer), `completed` (integer), `in_progress` (integer), `not_started` (integer), `blocked` (integer), and `completion_percentage` (float, 0.0 to 100.0).
6. THE TrackerStatus SHALL validate via a Pydantic model_validator that `summary.total_tasks` equals `len(task_progress)`.
7. THE TrackerStatus SHALL validate via a Pydantic model_validator that `summary.completed + summary.in_progress + summary.not_started + summary.blocked` equals `summary.total_tasks`.
8. THE TrackerStatus SHALL validate via a Pydantic model_validator that `summary.completion_percentage` equals `(summary.completed / summary.total_tasks) * 100` when total_tasks is greater than zero, and 0.0 when total_tasks is zero.
9. THE TaskProgress model SHALL include fields: `task_id` (string), `phase_number` (integer), `description` (string), `status` (TaskStatus enum), `mapped_config_rules` (list of strings), `compliance_results` (dict mapping rule name to Compliance_Status), `planned_completion_date` (optional date), `actual_completion_date` (optional datetime), and `blockers` (list of strings referencing blocking task_ids).
10. WHEN a TrackerStatus is serialized to JSON and then deserialized back to a TrackerStatus, THE TrackerStatus SHALL produce an equivalent object (round-trip property).
11. THE TrackerStatus SHALL include a `blockers` top-level field containing a list of objects, each with `blocked_task_id`, `blocking_task_ids`, and `reason` fields.

### Requirement 7: Dashboard Rendering

**User Story:** As an operator presenting progress to customer leadership, I want the tracker to produce a readable Markdown dashboard showing overall progress and per-task status, so that non-technical stakeholders can understand integration health at a glance.

#### Acceptance Criteria

1. WHEN the Integration_Tracker completes a poll, THE Dashboard_Renderer SHALL serialize the TrackerStatus to JSON using `model_dump_json(indent=2)` and write it to the configured output path.
2. WHEN the Integration_Tracker completes a poll, THE Dashboard_Renderer SHALL render the TrackerStatus to Markdown using a Jinja2 template.
3. THE Dashboard_Renderer SHALL include an executive summary section showing overall completion percentage, task counts by status, and the poll timestamp.
4. THE Dashboard_Renderer SHALL organize tasks by phase, showing each task's status, mapped Config rules, and compliance state within its phase group.
5. THE Dashboard_Renderer SHALL include a blockers section listing all currently blocked tasks with their blocking dependencies and recommended actions.
6. THE Dashboard_Renderer SHALL include a timeline section comparing planned versus actual completion dates for completed tasks.
7. IF all tasks are COMPLETED, THEN THE Dashboard_Renderer SHALL include a banner indicating integration tracking is complete.
8. THE Dashboard_Renderer SHALL use status indicators (COMPLETED, IN_PROGRESS, NOT_STARTED, BLOCKED) consistently without abbreviation throughout the Markdown output.

### Requirement 8: CLI Integration

**User Story:** As an operator running the tracker locally, I want to invoke Module 5 from the command line with a path to a MergePlan file, so that I can poll progress without a full agent pipeline.

#### Acceptance Criteria

1. WHEN invoked via `python -m acquirekit.agent.tools.tracker`, THE Integration_Tracker SHALL accept a `--plan` argument specifying the path to the MergePlan JSON file.
2. WHEN invoked via CLI with a `--output-dir` argument, THE Integration_Tracker SHALL write the JSON output and Markdown dashboard to the specified directory.
3. IF the `--output-dir` argument is not provided, THEN THE Integration_Tracker SHALL write outputs to the path configured in the `ACQUIREKIT_OUTPUT_PATH` environment variable.
4. WHEN invoked via CLI with a `--live` flag, THE Integration_Tracker SHALL poll AWS Config and produce a status based on real compliance evaluations.
5. WHEN invoked via CLI without the `--live` flag, THE Integration_Tracker SHALL produce a status snapshot using only the MergePlan structure (all tasks default to NOT_STARTED) without making any AWS API calls.
6. WHEN invoked via CLI, THE Integration_Tracker SHALL print a summary to stdout showing overall completion percentage, tasks by status, and output file paths.
7. IF the `--plan` argument points to a non-existent file, THEN THE Integration_Tracker SHALL exit with a non-zero exit code and print a descriptive error message including the missing file path.
8. WHEN invoked via CLI, THE Integration_Tracker SHALL accept optional `--role-arn` and `--external-id` arguments for cross-account access when `--live` is specified.

### Requirement 9: Fault Tolerance

**User Story:** As an operator running the tracker against real customer environments, I want the tracker to handle missing or disabled AWS Config access gracefully, so that partial results are still produced when some rules are inaccessible.

#### Acceptance Criteria

1. IF AWS Config is not enabled in the acquired account, THEN THE Config_Poller SHALL catch the resulting error, log a warning, and THE Integration_Tracker SHALL produce a TrackerStatus with all tasks set to NOT_STARTED and an `analysis_warnings` list explaining that AWS Config is unavailable.
2. IF a specific Config rule does not exist in the acquired account, THEN THE Config_Poller SHALL log a warning for that rule, skip the rule, and continue polling the remaining rules.
3. IF the STS AssumeRole for the acquired account fails, THEN THE Integration_Tracker SHALL raise a descriptive error indicating cross-account access could not be established, including the role ARN and error code.
4. IF the Config_Poller receives an AccessDeniedException for a specific rule, THEN THE Config_Poller SHALL log a warning, mark that rule as unevaluable in the TaskProgress, and continue polling the remaining rules.
5. WHEN one or more Config rules are inaccessible, THE Integration_Tracker SHALL include an `analysis_warnings` list in the TrackerStatus documenting which rules could not be evaluated and why.
6. IF all Config rules for a task are inaccessible, THEN THE Status_Resolver SHALL assign TaskStatus NOT_STARTED to that task rather than COMPLETED.
7. THE Integration_Tracker SHALL never abort entirely due to a single rule polling failure — partial results with warnings are preferred over no results.

### Requirement 10: Read-Only Enforcement

**User Story:** As a customer whose account is being monitored, I want assurance that the tracker only reads compliance data and never modifies anything, so that monitoring does not introduce risk to my production environment.

#### Acceptance Criteria

1. THE Integration_Tracker SHALL only call AWS Config read APIs: `GetComplianceDetailsByConfigRule`, `DescribeComplianceByConfigRule`, and `DescribeConfigRules`.
2. THE Integration_Tracker SHALL not call any AWS Config write APIs including `PutConfigRule`, `PutEvaluations`, `DeleteConfigRule`, `PutRemediationConfigurations`, or `StartRemediationExecution`.
3. THE Integration_Tracker SHALL not call any APIs outside of AWS Config and STS (for session management via the common SessionManager).
4. THE Integration_Tracker SHALL not modify, create, or delete any AWS resource in the acquired account or the parent account.
5. WHEN using the SessionManager, THE Integration_Tracker SHALL rely on the cross-account role's explicit Deny policy for all mutating actions as defence-in-depth beyond the application-level read-only constraint.

### Requirement 11: Re-Polling and Idempotency

**User Story:** As an operator monitoring progress over multiple days, I want to re-run the tracker against the same plan and get an updated snapshot each time, so that I can track how the integration evolves.

#### Acceptance Criteria

1. WHEN invoked multiple times against the same MergePlan, THE Integration_Tracker SHALL produce an independent TrackerStatus snapshot for each invocation reflecting the current Config compliance state at poll time.
2. THE Integration_Tracker SHALL not persist state between invocations — each poll is a fresh evaluation of the current compliance state against the plan.
3. WHEN producing a new TrackerStatus, THE Integration_Tracker SHALL use the current UTC timestamp for the `polled_at` field, distinct from any prior invocations.
4. THE Integration_Tracker SHALL produce deterministic results when the underlying Config compliance state has not changed between polls (same compliance state produces same TaskStatus assignments).
5. THE Integration_Tracker SHALL not require any lock file, database, or external state store to function correctly across re-polls.

### Requirement 12: Correctness Properties

**User Story:** As a developer writing property-based tests, I want clearly defined invariants on the TrackerStatus output, so that I can verify structural correctness regardless of specific compliance states.

#### Acceptance Criteria

1. FOR ALL valid TrackerStatus outputs, `summary.total_tasks` SHALL equal the number of TaskProgress entries in `task_progress` (count consistency).
2. FOR ALL valid TrackerStatus outputs, the sum of `summary.completed`, `summary.in_progress`, `summary.not_started`, and `summary.blocked` SHALL equal `summary.total_tasks` (partition completeness).
3. FOR ALL valid TrackerStatus outputs, `summary.completion_percentage` SHALL equal `(summary.completed / summary.total_tasks) * 100` when `summary.total_tasks` is greater than zero (percentage accuracy).
4. FOR ALL valid TrackerStatus outputs, every `task_id` in the `task_progress` list SHALL correspond to a task_id that exists in the source MergePlan (referential integrity with plan).
5. FOR ALL valid TrackerStatus outputs, no two TaskProgress entries SHALL share the same `task_id` (uniqueness).
6. FOR ALL valid TrackerStatus outputs, every task with status BLOCKED SHALL have a non-empty `blockers` list referencing task_ids that are not COMPLETED (blocker validity).
7. FOR ALL valid TrackerStatus outputs, every task with status COMPLETED SHALL have all mapped Config rules with compliance result COMPLIANT or NOT_APPLICABLE (completion correctness).
8. FOR ALL valid TrackerStatus outputs, serializing to JSON and deserializing back SHALL produce an equivalent TrackerStatus object (round-trip property).
9. FOR ALL valid TrackerStatus outputs, no task with unmet dependencies (dependency task_ids not in COMPLETED status) SHALL have status COMPLETED (dependency enforcement).
10. FOR ALL valid TrackerStatus outputs where `summary.total_tasks` is zero, `summary.completion_percentage` SHALL be 0.0 (zero-division safety).

### Requirement 13: Security and Data Handling

**User Story:** As a customer whose account is being monitored, I want assurance that sensitive data is handled safely during tracking, so that compliance state and account details are not leaked.

#### Acceptance Criteria

1. THE Integration_Tracker SHALL not log or persist AWS credentials, session tokens, access keys, or ExternalId values in any output file or log record.
2. THE Integration_Tracker SHALL not include raw AWS credentials in the TrackerStatus output — only account IDs, resource IDs, Config rule names, and compliance states.
3. WHEN using the SessionManager, THE Integration_Tracker SHALL rely on the session manager's secret redaction registration to prevent accidental credential leakage in log records.
4. THE Integration_Tracker SHALL not make outbound network calls to any endpoint other than AWS Config and STS service endpoints in the configured region.
5. THE Integration_Tracker SHALL not persist compliance evaluation data beyond the current execution context unless writing to the explicitly configured output directory.
