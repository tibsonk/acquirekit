"""Read-only verb classification for Module 1 (Discovery).

Per Requirements 6.1 and 6.2, the discovery scanner is permitted to invoke
only AWS APIs whose verb belongs to the Read-Only Verb Set:

* ``Describe*``, ``Get*``, ``List*``, ``Search``, ``Lookup*``
* plus ``sts:AssumeRole`` and ``sts:GetCallerIdentity`` for cross-account
  session establishment.

It is forbidden to invoke any API whose verb prefix is one of the mutating
verbs enumerated in Requirement 6.2: ``Create``, ``Update``, ``Put``,
``Delete``, ``Run``, ``Start``, ``Stop``, ``Terminate``, ``Modify``,
``Attach``, ``Detach``, ``Associate``, ``Disassociate``, ``Tag``, ``Untag``,
``Reboot``, ``Reset``, ``Restore``.

This module exports the two prefix sets and a classifier helper used by:

* the read-only-invariant guard inside :class:`DiscoveryScanner`
  (Property 1 in ``design.md``), and
* the property test in
  ``tests/unit/test_inventory_schema.py::test_is_read_only_verb_*``
  that validates Property 1 by sampling random API names and asserting the
  classifier's behaviour matches Requirements 6.1 / 6.2.

The classifier is intentionally based on prefix matching rather than an
exhaustive enumeration of AWS API names so it stays correct as boto3 grows.
The two prefix sets are disjoint at the string-prefix level (no element of
one set is a prefix of any element of the other set when read left-to-right
on a candidate API name), which lets the helper be a pure
``startswith``-style check.

The classifier is case-sensitive — AWS operation names are PascalCase and
the verb sets above are pinned in PascalCase. ``"describe_instances"`` (the
boto3 client method name) is therefore not treated as a read-only verb;
callers that hold a snake_case operation name MUST convert to PascalCase
(or equivalently, use the ``OperationName`` from boto3's service model)
before calling :func:`is_read_only_verb`.
"""

from __future__ import annotations

# Read-only verb prefixes Module 1 is permitted to invoke (Requirement 6.1).
#
# ``AssumeRole`` and ``GetCallerIdentity`` are listed explicitly because they
# are the only two STS operations the scanner is allowed to call. They are
# also covered by ``Get`` (in the case of ``GetCallerIdentity``) but pinning
# them by name keeps the contract obvious to readers.
READ_ONLY_VERBS: frozenset[str] = frozenset(
    {
        "Describe",
        "Get",
        "List",
        "Search",
        "Lookup",
        "AssumeRole",
        "GetCallerIdentity",
    }
)

# Mutating verb prefixes Module 1 must never invoke (Requirement 6.2).
MUTATING_VERBS: frozenset[str] = frozenset(
    {
        "Create",
        "Update",
        "Put",
        "Delete",
        "Run",
        "Start",
        "Stop",
        "Terminate",
        "Modify",
        "Attach",
        "Detach",
        "Associate",
        "Disassociate",
        "Tag",
        "Untag",
        "Reboot",
        "Reset",
        "Restore",
    }
)


def is_read_only_verb(api_name: str) -> bool:
    """Return ``True`` iff ``api_name`` begins with a read-only verb.

    Per Requirement 6.1, this returns ``True`` when ``api_name`` starts with
    one of the prefixes in :data:`READ_ONLY_VERBS`. Any other input — and in
    particular any name that begins with one of the mutating verbs in
    :data:`MUTATING_VERBS` (Requirement 6.2) — returns ``False``.

    Args:
        api_name: The PascalCase AWS operation name (e.g.,
            ``"DescribeInstances"``, ``"ListBuckets"``, ``"AssumeRole"``).

    Returns:
        ``True`` if ``api_name`` begins with a read-only verb prefix;
        ``False`` otherwise (including when ``api_name`` is empty or begins
        with a mutating verb).

    Examples:
        >>> is_read_only_verb("DescribeInstances")
        True
        >>> is_read_only_verb("ListBuckets")
        True
        >>> is_read_only_verb("AssumeRole")
        True
        >>> is_read_only_verb("GetCallerIdentity")
        True
        >>> is_read_only_verb("CreateBucket")
        False
        >>> is_read_only_verb("TerminateInstances")
        False
        >>> is_read_only_verb("")
        False
    """
    if not api_name:
        return False
    return any(api_name.startswith(verb) for verb in READ_ONLY_VERBS)


__all__ = [
    "MUTATING_VERBS",
    "READ_ONLY_VERBS",
    "is_read_only_verb",
]
