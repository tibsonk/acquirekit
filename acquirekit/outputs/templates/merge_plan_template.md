{# AcquireKit merge plan Markdown template (task 8.1).

   Renders a `MergePlan.model_dump(mode="json")` dict plus a `mermaid_diagram`
   string into the human-readable integration roadmap described in
   Requirement 8. Loaded by `MergePlanRenderer.write_markdown` (task 8.2)
   with `undefined=StrictUndefined`, `autoescape=False`, mirroring the
   Module 2 `ScorecardRenderer` contract.

   Context contract (what the renderer MUST pass):
     - schema_version              : str      (e.g. "1.0")
     - acquired_account_id         : str      (12-digit)
     - parent_account_id           : str      (12-digit)
     - generated_at                : str      (ISO 8601 UTC)
     - phases                      : list[dict]  each Phase.model_dump():
         phase_number (int), name (str), objectives (list[str]),
         estimated_duration_weeks (float), tasks (list[dict]):
           task_id, description, owner (bare str), effort_hours (float),
           priority (bare str), dependencies (list[str]), is_quick_win (bool)
         risk_factors (list[str]), success_criteria (list[str])
     - quick_wins                  : list[str]   task_id references
     - total_estimated_weeks       : float
     - metadata                    : dict     MergePlanMetadata.model_dump():
         source_inventory_account_id (str), source_conflict_count (int),
         source_scorecard_available (bool), model_id (str)

   Plus an additional template variable:
     - mermaid_diagram             : str      Full Mermaid flowchart string

   Because `Owner` and `Priority` inherit from `str`,
   `model_dump(mode="json")` renders them as bare strings ("acquired_team",
   "critical", ...), so all comparisons below are string comparisons.

   Whitespace: the `{%- ... -%}` form is used throughout so the rendered
   Markdown is well-formed regardless of whether the caller enables
   `trim_blocks` / `lstrip_blocks`. Section spacing is controlled by
   explicit blank lines in the literal body.
#}
{%- set priority_order = ["critical", "high", "medium", "low"] -%}
{%- set owner_labels = {
    "acquired_team": "Acquired Team",
    "parent_team": "Parent Team",
    "both": "Both Teams"
} -%}
{#- Macro: priority badge for inline use -#}
{%- macro priority_badge(pri) -%}
`{{ pri | upper }}`
{%- endmacro -%}
{#- Macro: owner label -#}
{%- macro owner_label(owner) -%}
{{ owner_labels.get(owner, owner) }}
{%- endmacro -%}
{#- Compute total tasks across all phases -#}
{%- set ns = namespace(total_tasks=0) -%}
{%- for phase in phases -%}
{%- set ns.total_tasks = ns.total_tasks + phase.tasks | length -%}
{%- endfor -%}
# AcquireKit Merge Plan — Account {{ acquired_account_id }} → {{ parent_account_id }}

_Generated at (UTC): {{ generated_at }}_

_Schema version: `{{ schema_version }}`_

## Executive Summary

| Metric | Value |
|---|---|
| Total phases | {{ phases | length }} |
| Total duration | {{ total_estimated_weeks }} weeks |
| Total tasks | {{ ns.total_tasks }} |
| Quick wins | {{ quick_wins | length }} |

## Dependency Graph

```mermaid
{{ mermaid_diagram }}
```

## Phase Details
{% for phase in phases %}

### Phase {{ phase.phase_number }}: {{ phase.name }}

**Duration:** {{ phase.estimated_duration_weeks }} weeks

**Objectives:**
{% for obj in phase.objectives -%}
- {{ obj }}
{% endfor %}
#### Tasks

| Task ID | Description | Owner | Priority | Effort (h) | Dependencies |
|---|---|---|---|---|---|
{% for task in phase.tasks -%}
| `{{ task.task_id }}` | {{ task.description }} | {{ owner_label(task.owner) }} | {{ priority_badge(task.priority) }} | {{ task.effort_hours }} | {{ task.dependencies | join(", ") if task.dependencies else "—" }} |
{% endfor %}
{%- if phase.risk_factors %}
#### Risk Factors
{% for risk in phase.risk_factors -%}
- {{ risk }}
{% endfor %}
{%- endif %}
{%- if phase.success_criteria %}
#### Success Criteria
{% for criterion in phase.success_criteria -%}
- {{ criterion }}
{% endfor %}
{%- endif %}
{%- endfor %}
{% if quick_wins %}

## Quick Wins

Tasks flagged as quick wins (effort ≤ 8h addressing HIGH/CRITICAL findings):

{# Build a lookup of quick-win task objects from all phases #}
| Task ID | Description | Owner | Effort (h) |
|---|---|---|---|
{%- for phase in phases -%}
{%- for task in phase.tasks -%}
{%- if task.task_id in quick_wins %}
| `{{ task.task_id }}` | {{ task.description }} | {{ owner_label(task.owner) }} | {{ task.effort_hours }} |
{%- endif -%}
{%- endfor -%}
{%- endfor %}
{% endif %}

{% if landing_zone %}
## Landing-Zone Readiness

{% if landing_zone.target_ou -%}
**Suggested target OU:** {{ "create" if landing_zone.target_ou.create else "use" }} `{{ landing_zone.target_ou.path }}`. {{ landing_zone.target_ou.reason }}
{% endif %}

| Severity | ID | Finding | Resolution |
|---|---|---|---|
{% for f in landing_zone.findings -%}
| {{ f.severity }} | `{{ f.finding_id }}` | {{ f.title }} | {{ f.recommended_resolution }} |
{% endfor %}
{% endif %}

## Metadata

| Field | Value |
|---|---|
| Source inventory account | `{{ metadata.source_inventory_account_id }}` |
| Source conflict count | {{ metadata.source_conflict_count }} |
| Scorecard available | {{ "Yes" if metadata.source_scorecard_available else "No" }} |
| Model ID | `{{ metadata.model_id }}` |
