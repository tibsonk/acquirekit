{# AcquireKit conflict report Markdown template (task 13.1).

   Renders a `ConflictReport.model_dump()` dict into the human-readable
   report described in Requirement 8. Loaded by
   `ConflictReportRenderer.write_markdown` (task 13.2) with
   `undefined=StrictUndefined`, `autoescape=False`, exactly mirroring the
   Module 1 `InventoryRenderer` contract.

   Context contract (what the renderer MUST pass — i.e. the flat
   `ConflictReport.model_dump()`):
     - schema_version          : str            (e.g. "1.0")
     - acquired_account_id      : str            (12-digit)
     - parent_account_id        : str            (12-digit)
     - analysis_timestamp       : datetime       (UTC; str()-rendered)
     - conflicts                : list[dict]     each ConflictEntry.model_dump():
         conflict_id, conflict_type (bare str), severity (bare str),
         title, description, acquired_resource_id, parent_resource_id,
         recommended_resolution, metadata (dict)
     - summary                  : dict           ConflictSummary.model_dump():
         total_conflicts (int),
         conflicts_by_type (dict[str,int]; keys are bare ConflictType values),
         conflicts_by_severity (dict[str,int]; keys are bare Severity values)
     - analysis_warnings        : list[dict]     each AnalysisWarning.model_dump():
         analyzer, message, skipped_resource (str|None)

   Because `ConflictType` and `Severity` inherit from `str`, `model_dump()`
   renders both the entry fields and the summary-dict keys as bare strings
   ("CIDR_OVERLAP", "CRITICAL", ...), so all comparisons below are string
   comparisons — no enum import is needed in the template.

   Grouping + sorting are performed *in the template* (the renderer passes
   the raw dump, same as the inventory template): conflicts are grouped by
   type in a fixed canonical order, and within each type sorted
   CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO (Req 8.3).

   Whitespace: the `{%- ... -%}` form is used throughout so the rendered
   Markdown is well-formed regardless of whether the caller enables
   `trim_blocks` / `lstrip_blocks`. Section spacing is controlled by
   explicit blank lines in the literal body.
#}
{%- set severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] -%}
{%- set type_order = [
    "CIDR_OVERLAP",
    "NAMING_COLLISION",
    "IAM_CONTRADICTION",
    "SECURITY_GROUP_OVERLAP",
    "RESOURCE_QUOTA"
] -%}
{%- set type_labels = {
    "CIDR_OVERLAP": "CIDR Overlaps",
    "NAMING_COLLISION": "Naming Collisions",
    "IAM_CONTRADICTION": "IAM Contradictions",
    "SECURITY_GROUP_OVERLAP": "Security Group Overlaps",
    "RESOURCE_QUOTA": "Resource Quota Conflicts"
} -%}
# AcquireKit Conflict Report — Acquired {{ acquired_account_id }} → Parent {{ parent_account_id }}

_Analysis timestamp (UTC): {{ analysis_timestamp }}_

_Schema version: `{{ schema_version }}`_
{% if not conflicts %}
## Result

**No conflicts detected — the environments appear compatible for integration.**

The conflict detector compared the acquired account (`{{ acquired_account_id }}`)
against the parent baseline (`{{ parent_account_id }}`) and found no CIDR
overlaps, naming collisions, IAM contradictions, security group overlaps, or
resource quota conflicts.
{%- else %}
## Executive Summary

**Total conflicts:** {{ summary.total_conflicts }}

### Conflicts by severity

| Severity | Count |
|---|---|
{% for severity in severity_order -%}
{% if severity in summary.conflicts_by_severity -%}
| `{{ severity }}` | {{ summary.conflicts_by_severity[severity] }} |
{% endif -%}
{% endfor %}
### Conflicts by type

| Conflict type | Count |
|---|---|
{% for type in type_order -%}
{% if type in summary.conflicts_by_type -%}
| {{ type_labels[type] }} (`{{ type }}`) | {{ summary.conflicts_by_type[type] }} |
{% endif -%}
{% endfor %}
## Conflicts by Type
{% for type in type_order %}
{%- set type_conflicts = conflicts | selectattr('conflict_type', 'equalto', type) | list -%}
{% if type_conflicts %}
### {{ type_labels[type] }} (`{{ type }}`)

{{ type_conflicts | length }} conflict(s).
{% for severity in severity_order -%}
{% for conflict in type_conflicts | selectattr('severity', 'equalto', severity) | list | sort(attribute='conflict_id') %}
#### [{{ conflict.severity }}] {{ conflict.title }}

- **Conflict ID:** `{{ conflict.conflict_id }}`
- **Severity:** `{{ conflict.severity }}`
- **Acquired resource:** {% if conflict.acquired_resource_id %}`{{ conflict.acquired_resource_id }}`{% else %}_n/a_{% endif %}
- **Parent resource:** {% if conflict.parent_resource_id %}`{{ conflict.parent_resource_id }}`{% else %}_n/a_{% endif %}

{{ conflict.description }}

**Recommended resolution:** {{ conflict.recommended_resolution }}
{%- if conflict.metadata %}

<details><summary>Details</summary>

| Key | Value |
|---|---|
{% for key, value in conflict.metadata.items() | sort -%}
| `{{ key }}` | {{ value }} |
{% endfor -%}

</details>
{%- endif %}
{% endfor -%}
{% endfor -%}
{% endif -%}
{% endfor -%}
{% endif %}
{% if analysis_warnings %}
## Analysis Warnings

{{ analysis_warnings | length }} warning(s) were recorded during analysis. Findings
for the affected analyzers or resources may be incomplete.

| Analyzer | Skipped resource | Message |
|---|---|---|
{% for warning in analysis_warnings -%}
| `{{ warning.analyzer }}` | {% if warning.skipped_resource %}`{{ warning.skipped_resource }}`{% else %}—{% endif %} | {{ warning.message }} |
{% endfor -%}
{% endif %}
