# Migration runbook: account {{ rb.acquired_account_id }}

Target OU: `{{ rb.target_ou_path }}`. Parent organization: `{{ rb.parent_organization_id or "unknown" }}`. Management account: `{{ rb.management_account_id or "unknown" }}`. Control Tower: {{ "enabled" if rb.control_tower_enabled else "not found" }}.

AcquireKit wrote this runbook and never runs it. Every command is for a person to run, in the account named in the step, with credentials for that account. Read each step, run its commands, run its check, and stop if the check does not give the expected result. Steps marked **HARD TO UNDO** need a second pair of eyes.

Commands use shell variables such as `$TARGET_OU_ID`. A step that sets a variable says so under "Sets". A variable lives only in the shell where it was set, so it is lost when you change account or open a new shell. Each step lists, under "New shell or account?", read-only lookup commands that set again the variables it uses. Run them first in that case. Never re-run a step that creates something just to get its variable back.
{% if rb.variables %}

## Set before you start

{% for v in rb.variables %}
- `{{ v.name }}`: {{ v.description }}
{% endfor %}
{% endif %}
{% if rb.warnings %}

## Warnings

{% for w in rb.warnings %}
- {{ w }}
{% endfor %}
{% endif %}

## Overview

| Phase | Steps | Hard to undo | Minutes |
|---|---|---|---|
{% for p in rb.phases %}
| {{ p.phase_id }} {{ p.name }} | {{ p.steps|length }} | {{ p.steps|selectattr("hard_to_undo")|list|length }} | {{ p.steps|sum(attribute="est_minutes") }} |
{% endfor %}
{% for p in rb.phases %}

## {{ p.phase_id }}: {{ p.name }}

{{ p.goal }}
{% for s in p.steps %}

### {{ s.step_id }} {{ s.title }}{% if s.hard_to_undo %} (HARD TO UNDO){% endif %}


- **Severity:** {{ s.severity.value }}. **About:** {{ s.est_minutes }} min.
- **Run as:** {{ s.run_as.role.value }} in {{ s.run_as.account_label }}{% if s.run_as.account_id %} (`{{ s.run_as.account_id }}`){% endif %}{% if s.region %}, Region `{{ s.region }}`{% endif %}.
- **Why:** {{ s.why }}
{% if s.depends_on %}
- **Depends on:** {{ s.depends_on|join(", ") }}
{% endif %}
{% if s.hard_to_undo %}
- **Why it is hard to undo:** {{ s.hard_to_undo_reason }}
{% endif %}
{% if s.addresses %}
- **Resolves:** {{ s.addresses|join(", ") }}
{% endif %}
{% if s.exports %}
- **Sets:** {% for e in s.exports %}`${{ e }}`{% if not loop.last %}, {% endif %}{% endfor %}

{% endif %}
{% if s.console_path %}

Console: {{ s.console_path }}
{% endif %}
{% if s.recover %}

New shell or account? First set the variables again:

```bash
{% for c in s.recover %}
{{ c }}
{% endfor %}
```
{% endif %}
{% if s.commands %}

```bash
{% for c in s.commands %}
{{ c }}
{% endfor %}
```
{% endif %}

Check{% if s.check.commands %}:

```bash
{% for c in s.check.commands %}
{{ c }}
{% endfor %}
```

Expect:{% else %}. Expect:{% endif %} {{ s.check.expect }}

Rollback{% if s.rollback.run_as %} (run as {{ s.rollback.run_as.role.value }} in {{ s.rollback.run_as.account_label }}{% if s.rollback.run_as.account_id %}, `{{ s.rollback.run_as.account_id }}`{% endif %}){% endif %}: {{ s.rollback.note }}
{% if s.rollback.commands %}

```bash
{% for c in s.rollback.commands %}
{{ c }}
{% endfor %}
```
{% endif %}
{% endfor %}
{% endfor %}
