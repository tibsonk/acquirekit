# Management-account mapping: account {{ m.acquired_account_id }}

Parent organization `{{ m.parent_organization_id or "unknown" }}`, management account `{{ m.management_account_id or "unknown" }}`. Control Tower: {{ "enabled" if m.control_tower_enabled else "not found" }}.

## Target OU

**`{{ m.target_ou.path }}`**{% if m.target_ou.create %} (create){% endif %} [{{ m.target_ou.severity.value }}, owner {{ m.target_ou.owner.value }}]. {{ m.target_ou.reason }}

Action: {{ m.target_ou.recommended_action }}

## SCPs on the path

{% if m.scps_on_path %}
| Policy | Attached to |
|---|---|
{% for p in m.scps_on_path %}
| {{ p.name }} (`{{ p.policy_id }}`) | {{ p.attached_to }} |
{% endfor %}
{% else %}
No SCP is attached on this path.
{% endif %}

### What they deny or break

{% if m.scp_impacts %}
| Severity | Owner | Policy | Denied | Affects | Action |
|---|---|---|---|---|---|
{% for i in m.scp_impacts %}
| {{ i.severity.value }} | {{ i.owner.value }} | {{ i.policy_name }} | {{ i.denied|join(", ") }} | {% for a in i.affected %}{{ a.count }} x {{ a.resource_type }}{% if not loop.last %}; {% endif %}{% else %}no discovered resource{% endfor %} | {{ i.recommended_action }} |
{% endfor %}
{% else %}
None of these SCPs denies a service, action or Region that the account uses.
{% endif %}

## Control Tower controls that will flag the account

{% if m.control_impacts %}
| Severity | Owner | Controls | Flags | Action |
|---|---|---|---|---|
{% for c in m.control_impacts %}
| {{ c.severity.value }} | {{ c.owner.value }} | {{ c.title }} ({{ c.control_ids|length }}) | {{ c.flags }} | {{ c.recommended_action }} |
{% endfor %}
{% else %}
No Control Tower control applies on this path.
{% endif %}

## Shared jobs taken over by parent accounts

| Severity | Owner | Job | Parent account | Found by | In the acquired account | Action |
|---|---|---|---|---|---|---|
{% for j in m.shared_jobs %}
| {{ j.severity.value }} | {{ j.owner.value }} | {{ j.job }} | {{ j.parent_account_name or "-" }} `{{ j.parent_account_id or "none" }}` | {{ j.found_by }} | {{ j.in_acquired_account }} | {{ j.recommended_action }} |
{% endfor %}

## Network ranges

{% if m.cidr %}
| Severity | Owner | VPCs | Range | Overlaps | Proposed range | Action |
|---|---|---|---|---|---|---|
{% for c in m.cidr %}
| {{ c.severity.value }} | {{ c.owner.value }} | {{ c.vpc_ids|join(", ") }} ({{ c.regions|join(", ") }}) | {{ c.cidr }}{% if c.is_default %} (default){% endif %} | {{ c.overlaps|join("; ") or "none" }} | {{ c.proposed_cidr or "-" }} | {{ c.recommended_action }} |
{% endfor %}
{% else %}
No range was compared.
{% endif %}

## Identity mapping

| Severity | Owner | Source | Treatment | Permission set | Group | Action |
|---|---|---|---|---|---|---|
{% for i in m.identity %}
| {{ i.severity.value }} | {{ i.owner.value }} | {{ i.source_kind }}: {{ i.source_names[:5]|join(", ") }}{% if i.source_names|length > 5 %} and {{ i.source_names|length - 5 }} more{% endif %} | {{ i.treatment }} | {{ i.permission_set or "-" }} | {{ i.group_name or "-" }} | {{ i.recommended_action }} |
{% endfor %}
{% if m.warnings %}

## Warnings

{% for w in m.warnings %}
- {{ w }}
{% endfor %}
{% endif %}
