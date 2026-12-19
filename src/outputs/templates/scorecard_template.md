{# AcquireKit security posture scorecard Markdown template (task 12.1).

   Renders a `SecurityScorecard.model_dump(mode="json")` dict into the
   human-readable report described in Requirement 7. Loaded by
   `ScorecardRenderer.write_markdown` (task 12.2) with
   `undefined=StrictUndefined`, `autoescape=False`, exactly mirroring the
   Module 3 `ConflictReportRenderer` contract.

   Context contract (what the renderer MUST pass — i.e. the flat
   `SecurityScorecard.model_dump(mode="json")`):
     - schema_version          : str            (e.g. "1.0")
     - account_id              : str            (12-digit)
     - assessment_timestamp    : str            (ISO 8601 UTC)
     - inventory_path          : str
     - baseline_path           : str
     - gaps                    : list[dict]     each SecurityGap.model_dump():
         gap_id, dimension (bare str), finding, severity (bare str),
         current_state, required_state, remediation,
         estimated_effort_hours (float), resource_id, metadata (dict)
     - summary                 : dict           ScorecardSummary.model_dump():
         total_gaps (int),
         gaps_by_dimension (dict[str,int]; keys are bare SecurityDimension values),
         gaps_by_severity (dict[str,int]; keys are bare Severity values)
     - warnings                : list[dict]     each ScorecardWarning.model_dump():
         dimension (bare str), message (str), resources_skipped (int)

   Because `SecurityDimension` and `Severity` inherit from `str`,
   `model_dump(mode="json")` renders both the entry fields and the
   summary-dict keys as bare strings ("IAM", "CRITICAL", ...), so all
   comparisons below are string comparisons — no enum import is needed.

   Grouping + sorting are performed *in the template* (the renderer passes
   the raw dump, same as the conflict template): findings are grouped by
   dimension in a fixed canonical order, and within each dimension sorted
   CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO (Req 7.3).

   Whitespace: the `{%- ... -%}` form is used throughout so the rendered
   Markdown is well-formed regardless of whether the caller enables
   `trim_blocks` / `lstrip_blocks`. Section spacing is controlled by
   explicit blank lines in the literal body.
#}
{%- set severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] -%}
{%- set dimension_order = [
    "IAM",
    "Encryption",
    "Network",
    "Logging",
    "Tagging",
    "DataProtection",
    "IncidentResponse",
    "Compliance"
] -%}
{%- set dimension_labels = {
    "IAM": "IAM",
    "Encryption": "Encryption",
    "Network": "Network",
    "Logging": "Logging",
    "Tagging": "Tagging",
    "DataProtection": "Data Protection",
    "IncidentResponse": "Incident Response",
    "Compliance": "Compliance"
} -%}
{#- Macro: severity badge for inline use -#}
{%- macro severity_badge(sev) -%}
`{{ sev }}`
{%- endmacro -%}
{#- Macro: compute overall risk rating from gaps_by_severity -#}
{%- macro overall_risk_rating(gaps_by_severity) -%}
{%- if gaps_by_severity.get("CRITICAL", 0) > 0 -%}
CRITICAL
{%- elif gaps_by_severity.get("HIGH", 0) > 0 -%}
HIGH
{%- elif gaps_by_severity.get("MEDIUM", 0) > 0 -%}
MEDIUM
{%- elif gaps_by_severity.get("LOW", 0) > 0 -%}
LOW
{%- elif gaps_by_severity.get("INFO", 0) > 0 -%}
INFO
{%- else -%}
NONE
{%- endif -%}
{%- endmacro -%}
# AcquireKit Security Posture Scorecard — Account {{ account_id }}

_Assessment timestamp (UTC): {{ assessment_timestamp }}_

_Schema version: `{{ schema_version }}`_

_Inventory: `{{ inventory_path }}`_ | _Baseline: `{{ baseline_path }}`_
{% if not gaps %}
## Result

**Security posture meets baseline — no gaps detected.**

The security assessment compared account `{{ account_id }}` against the
configured baseline and found no security gaps across all eight dimensions
(IAM, Encryption, Network, Logging, Tagging, Data Protection, Incident
Response, Compliance).
{%- else %}
## Executive Summary

**Total gaps:** {{ summary.total_gaps }}

**Overall risk rating:** {{ severity_badge(overall_risk_rating(summary.gaps_by_severity)) }}

### Gaps by severity

| Severity | Count |
|---|---|
{% for sev in severity_order -%}
{% if sev in summary.gaps_by_severity -%}
| {{ severity_badge(sev) }} | {{ summary.gaps_by_severity[sev] }} |
{% endif -%}
{% endfor %}
### Gaps by dimension

| Dimension | Count |
|---|---|
{% for dim in dimension_order -%}
{% if dim in summary.gaps_by_dimension -%}
| {{ dimension_labels[dim] }} | {{ summary.gaps_by_dimension[dim] }} |
{% endif -%}
{% endfor %}
## Findings by Dimension
{% for dim in dimension_order %}
{%- set dim_gaps = gaps | selectattr('dimension', 'equalto', dim) | list -%}
{% if dim_gaps %}
### {{ dimension_labels[dim] }}

{{ dim_gaps | length }} gap(s) detected.
{% for sev in severity_order -%}
{% for gap in dim_gaps | selectattr('severity', 'equalto', sev) | list | sort(attribute='gap_id') %}
#### {{ severity_badge(gap.severity) }} {{ gap.finding }}

- **Gap ID:** `{{ gap.gap_id }}`
- **Severity:** {{ severity_badge(gap.severity) }}
- **Resource:** `{{ gap.resource_id }}`
- **Current state:** {{ gap.current_state }}
- **Required state:** {{ gap.required_state }}
- **Estimated effort:** {{ gap.estimated_effort_hours }}h

**Remediation:** {{ gap.remediation }}
{%- if gap.metadata %}

<details><summary>Details</summary>

| Key | Value |
|---|---|
{% for key, value in gap.metadata.items() | sort -%}
| `{{ key }}` | {{ value }} |
{% endfor -%}

</details>
{%- endif %}
{% endfor -%}
{% endfor -%}
{% endif -%}
{% endfor %}
## Findings by Severity
{% for sev in severity_order %}
{%- set sev_gaps = gaps | selectattr('severity', 'equalto', sev) | list -%}
{% if sev_gaps %}
### {{ severity_badge(sev) }} — {{ sev_gaps | length }} gap(s)
{% for gap in sev_gaps | sort(attribute='gap_id') %}
- **[{{ gap.dimension }}]** {{ gap.finding }} — Resource: `{{ gap.resource_id }}` ({{ gap.estimated_effort_hours }}h)
{%- endfor %}
{% endif -%}
{% endfor %}
## Remediation Priority List

Ordered by severity (CRITICAL first), then estimated effort (ascending).

| # | Severity | Dimension | Finding | Resource | Effort (h) | Remediation |
|---|---|---|---|---|---|---|
{%- set ns = namespace(counter=1) %}
{% for sev in severity_order -%}
{% for gap in gaps | selectattr('severity', 'equalto', sev) | list | sort(attribute='estimated_effort_hours') -%}
| {{ ns.counter }} | {{ severity_badge(gap.severity) }} | {{ dimension_labels.get(gap.dimension, gap.dimension) }} | {{ gap.finding }} | `{{ gap.resource_id }}` | {{ gap.estimated_effort_hours }} | {{ gap.remediation }} |
{%- set ns.counter = ns.counter + 1 %}
{% endfor -%}
{% endfor -%}
{% endif %}
{% if warnings %}
## Warnings

{{ warnings | length }} warning(s) were recorded during assessment. Findings
for the affected dimensions may be incomplete.

| Dimension | Resources skipped | Message |
|---|---|---|
{% for warning in warnings -%}
| {{ dimension_labels.get(warning.dimension, warning.dimension) }} | {{ warning.resources_skipped }} | {{ warning.message }} |
{% endfor -%}
{% endif %}
