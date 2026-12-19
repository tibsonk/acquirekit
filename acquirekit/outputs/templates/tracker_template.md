{# AcquireKit integration tracker dashboard Markdown template (task 8.1).

   Renders a `TrackerStatus.model_dump(mode="json")` dict into the
   human-readable dashboard described in Requirement 7. Loaded by
   `DashboardRenderer._render_markdown` (task 8.2) with
   `undefined=StrictUndefined`, `autoescape=False`, matching the
   pattern established by the scorecard and conflict templates.

   Context contract (what the renderer MUST pass — the flat
   `TrackerStatus.model_dump(mode="json")`):
     - schema_version          : str            (e.g. "1.0")
     - plan_id                 : str
     - polled_at               : str            (ISO 8601 UTC)
     - task_progress           : list[dict]     each TaskProgress.model_dump():
         task_id, phase_number (int), description, status (bare str),
         mapped_config_rules (list[str]),
         compliance_results (dict[str, str]),
         planned_completion_date (str|null),
         actual_completion_date (str|null),
         blockers (list[str])
     - summary                 : dict           TrackerSummary.model_dump():
         total_tasks (int), completed (int), in_progress (int),
         not_started (int), blocked (int), completion_percentage (float)
     - blockers                : list[dict]     each BlockerEntry.model_dump():
         blocked_task_id (str), blocking_task_ids (list[str]), reason (str)
     - analysis_warnings       : list[str]

   Because `TaskStatus` and `ComplianceStatus` inherit from `str`,
   `model_dump(mode="json")` renders them as bare strings ("COMPLETED",
   "NON_COMPLIANT", ...), so all comparisons below are string comparisons.

   Whitespace: the `{%- ... -%}` form is used throughout so the rendered
   Markdown is well-formed regardless of trim_blocks / lstrip_blocks.
   Section spacing is controlled by explicit blank lines in the literal body.
#}
{%- set status_order = ["COMPLETED", "IN_PROGRESS", "NOT_STARTED", "BLOCKED"] -%}
# AcquireKit Integration Tracker — {{ plan_id }}

_Polled at (UTC): {{ polled_at }}_

_Schema version: `{{ schema_version }}`_
{%- if summary.completion_percentage == 100.0 %}

---

> **ALL TASKS COMPLETED**

All {{ summary.total_tasks }} integration tasks have reached COMPLETED status. Integration tracking is complete.

---
{%- endif %}

## Executive Summary

**Completion: {{ "%.1f" | format(summary.completion_percentage) }}%**

| Status | Count |
|---|---|
| COMPLETED | {{ summary.completed }} |
| IN_PROGRESS | {{ summary.in_progress }} |
| NOT_STARTED | {{ summary.not_started }} |
| BLOCKED | {{ summary.blocked }} |
| **Total** | **{{ summary.total_tasks }}** |

{%- set phases = task_progress | map(attribute='phase_number') | list | unique | sort %}

## Task Progress by Phase
{% for phase in phases %}
{%- set phase_tasks = task_progress | selectattr('phase_number', 'equalto', phase) | list %}
### Phase {{ phase }}

| Task ID | Description | Status | Mapped Rules | Compliance |
|---|---|---|---|---|
{%- for task in phase_tasks %}
| {{ task.task_id }} | {{ task.description }} | {{ task.status }} | {{ task.mapped_config_rules | join(", ") if task.mapped_config_rules else "—" }} | {% if task.compliance_results -%}{%- for rule, state in task.compliance_results.items() -%}{{ rule }}: {{ state }}{% if not loop.last %}; {% endif %}{%- endfor -%}{%- else -%}—{%- endif %} |
{%- endfor %}
{% endfor %}
{%- if blockers %}

## Blockers

{{ blockers | length }} task(s) currently blocked.

| Blocked Task | Blocking Dependencies | Reason |
|---|---|---|
{%- for blocker in blockers %}
| {{ blocker.blocked_task_id }} | {{ blocker.blocking_task_ids | join(", ") }} | {{ blocker.reason }} |
{%- endfor %}

**Recommended actions:**
{%- for blocker in blockers %}
- Unblock `{{ blocker.blocked_task_id }}` by completing: {{ blocker.blocking_task_ids | join(", ") }}
{%- endfor %}
{%- endif %}
{%- set completed_tasks = task_progress | selectattr('status', 'equalto', 'COMPLETED') | selectattr('actual_completion_date') | list %}
{%- if completed_tasks %}

## Timeline

Completed tasks with actual completion dates.

| Task ID | Description | Planned Completion | Actual Completion |
|---|---|---|---|
{%- for task in completed_tasks %}
| {{ task.task_id }} | {{ task.description }} | {{ task.planned_completion_date if task.planned_completion_date else "—" }} | {{ task.actual_completion_date }} |
{%- endfor %}
{%- endif %}
{%- if analysis_warnings %}

## Warnings

{{ analysis_warnings | length }} warning(s) were recorded during polling. Some task statuses may be incomplete.

{%- for warning in analysis_warnings %}
- {{ warning }}
{%- endfor %}
{%- endif %}
