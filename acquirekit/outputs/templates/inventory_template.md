{# AcquireKit inventory Markdown template (task 10.2).

   Renders an `EnvironmentInventory.model_dump()` dict into the
   human-readable report described in Requirement 8. Loaded by
   `InventoryRenderer.write_markdown` (task 10.3) with
   `undefined=StrictUndefined`, `autoescape=False`.

   Section order (locked by the task spec):
     1. Title (Req. 8.2)
     2. Summary — total / by-type / regions covered (Req. 8.3)
     3. Per-region resource breakdown (Req. 8.4)
     4. VPCs and CIDR blocks (Req. 8.5)
     5. IAM roles (Req. 8.6)
     6. Cost summary, only when ``cost_summary`` (Req. 8.7)
     7. Cross-Account References (Req. 8.8)
     8. Partial Data Warnings, only when ``warnings`` (Req. 8.9)

   Defensive review (Req. 11.3): this template MUST NOT reference any
   AWS credential or shared-secret field names (the four credential
   fields, the AgentCore shared secret, etc.). None of those values
   exist on ``EnvironmentInventory``, and a substring grep over this
   file for those names is the second line of defence the task spec
   calls out.

   Whitespace: the ``{%- ... -%}`` form is used everywhere so that the
   rendered output is well-formed Markdown regardless of whether the
   caller enables ``trim_blocks`` / ``lstrip_blocks`` on the Jinja2
   environment. Section spacing is controlled by explicit blank lines
   in the literal template body.
#}
# AcquireKit Inventory — Account {{ account_id }} — {{ scan_timestamp }}

_Schema version: `{{ schema_version }}`_

## Summary

- **Total resources:** {{ total_resources }}
- **Regions scanned ({{ regions_scanned | length }}):** {% if regions_scanned %}{{ regions_scanned | sort | join(', ') }}{% else %}_none_{% endif %}
{%- if regions_skipped %}
- **Regions skipped ({{ regions_skipped | length }}):** {{ regions_skipped | sort | join(', ') }}
{%- endif %}
- **Scan duration:** {{ "%.2f" | format(scan_duration_seconds) }}s

### Resources by type

{% if resources_by_type -%}
| Resource type | Count |
|---|---|
{% for type, count in resources_by_type.items() | sort -%}
| `{{ type }}` | {{ count }} |
{% endfor -%}
{% else -%}
_No resources discovered._
{%- endif %}

## Per-region resource breakdown

{% if regions_scanned -%}
{% for region in regions_scanned | sort -%}
### {{ region }}

{% set region_resources = resources | selectattr('region', 'equalto', region) | list -%}
{% if region_resources -%}
| Resource type | Count |
|---|---|
{% for type in region_resources | map(attribute='resource_type') | unique | sort -%}
| `{{ type }}` | {{ region_resources | selectattr('resource_type', 'equalto', type) | list | length }} |
{% endfor %}
{% else -%}
_No resources discovered in this region._

{% endif -%}
{% endfor -%}
{% else -%}
_No regions were scanned._
{%- endif %}

## VPCs and CIDR blocks

{% if vpcs -%}
{% for vpc in vpcs | sort(attribute='vpc_id') -%}
### VPC `{{ vpc.vpc_id }}` (region: {{ vpc.region }})

- **Primary CIDR:** `{{ vpc.cidr_block }}`
- **Default VPC:** {{ "Yes" if vpc.is_default else "No" }}
{%- if vpc.additional_cidr_blocks %}
- **Additional CIDRs:** {% for cidr in vpc.additional_cidr_blocks %}`{{ cidr }}`{% if not loop.last %}, {% endif %}{% endfor %}
{%- endif %}
- **Subnets:** {{ vpc.subnets | length }}
{%- if vpc.subnets %}
{% for subnet in vpc.subnets | sort(attribute='subnet_id') -%}
  - `{{ subnet.subnet_id }}` ({{ subnet.availability_zone }}, `{{ subnet.cidr_block }}`, {{ "public" if subnet.is_public else "private" }})
{% endfor -%}
{%- endif %}
{%- if vpc.nat_gateway_ids %}
- **NAT Gateways:** {{ vpc.nat_gateway_ids | join(', ') }}
{%- endif %}
{%- if vpc.peering_connection_ids %}
- **VPC Peerings:** {{ vpc.peering_connection_ids | join(', ') }}
{%- endif %}

{% endfor -%}
{% else -%}
_No VPCs discovered._
{%- endif %}

## IAM roles

{% if iam_roles -%}
{% for role in iam_roles | sort(attribute='role_name') -%}
### `{{ role.role_name }}`

- **ARN:** `{{ role.arn }}`
{%- if role.last_used_at %}
- **Last used:** {{ role.last_used_at }}{% if role.last_used_region %} in `{{ role.last_used_region }}`{% endif %}
{%- else %}
- **Last used:** _never_
{%- endif %}
- **Attached managed policies:** {{ role.attached_managed_policies | length }}
{%- if role.attached_managed_policies %}
{% for policy_arn in role.attached_managed_policies | sort -%}
  - `{{ policy_arn }}`
{% endfor -%}
{%- endif %}
- **Inline policies:** {{ role.inline_policy_names | length }}
{%- if role.inline_policy_names %}
{% for policy_name in role.inline_policy_names | sort -%}
  - `{{ policy_name }}`
{% endfor -%}
{%- endif %}

{% endfor -%}
{% else -%}
_No IAM roles discovered._
{%- endif %}
{% if cost_summary %}
## Cost summary

- **Lookback:** {{ cost_summary.lookback_months }} month(s) ({{ cost_summary.granularity }})
- **Total:** ${{ "%.2f" | format(cost_summary.total_usd) }} USD

{% if cost_summary.entries -%}
| Month | Service | Amount (USD) |
|---|---|---|
{% for entry in cost_summary.entries | sort(attribute='month') -%}
| {{ entry.month }} | {{ entry.service }} | ${{ "%.2f" | format(entry.amount_usd) }} |
{% endfor -%}
{% else -%}
_No cost entries returned by Cost Explorer for the lookback window._
{%- endif %}
{% endif %}
## Cross-Account References

{% if cross_account_references -%}
{% for ref in cross_account_references | sort(attribute='source_resource_arn') -%}
- **{{ ref.relationship }}** — `{{ ref.source_resource_arn }}` ({{ ref.source_resource_type }}) → account `{{ ref.foreign_account_id }}`
  - {{ ref.detail }}
{% endfor -%}
{% else -%}
_No cross-account references found._
{%- endif %}
{% if warnings %}
## Partial Data Warnings

{{ warnings | length }} warning(s) emitted during scan.

| Service | Region | Resource | Error code | Message |
|---|---|---|---|---|
{% for warning in warnings -%}
| `{{ warning.service }}` | `{{ warning.region }}` | {% if warning.resource_id %}`{{ warning.resource_id }}`{% else %}—{% endif %} | {% if warning.error_code %}`{{ warning.error_code }}`{% else %}—{% endif %} | {{ warning.message }} |
{% endfor -%}
{% endif %}
{% if scan_profile == "full" and extended_resources %}
## Extended Resources

> **Note:** Extended resources were not compared against the parent baseline.
> They are listed here for disposition planning during integration.

{% for resource_type, entries in extended_resources_by_type.items() %}
### {{ resource_type }}

| Region | Count |
|--------|-------|
{% for region, count in entries.items() %}
| {{ region }} | {{ count }} |
{% endfor %}

{% endfor %}
{% endif %}
