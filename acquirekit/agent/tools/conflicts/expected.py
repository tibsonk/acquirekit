"""Roles and VPCs that exist in every AWS account, so they are not integration conflicts.

Every account has service-linked roles, and accounts set up with Control Tower, IAM Identity
Center, Organizations, StackSets or the CDK carry their own roles. Raising a naming collision
or an IAM contradiction for each of them buries the real findings. The analyzers leave them
out and add one INFO summary entry that lists what they left out.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from fnmatch import fnmatchcase

#: Comma-separated extra role-name patterns (``fnmatch`` style) to treat as expected, for
#: example the role an operator signs in with.
EXPECTED_ROLES_ENV = "ACQUIREKIT_EXPECTED_ROLES"

# Role names that AWS services and AWS setup tools create in every account.
_EXPECTED_NAME_PATTERNS: tuple[str, ...] = (
    "AWSServiceRoleFor*",
    "AWSReservedSSO_*",
    "AWSControlTower*",
    "aws-controltower-*",
    "OrganizationAccountAccessRole",
    "stacksets-exec-*",
    "AcquireKit*Role",
)

# Role paths that only AWS creates.
_EXPECTED_PATH_MARKERS: tuple[str, ...] = ("/aws-service-role/", "/aws-reserved/")

# CDK bootstrap roles: cdk-<qualifier>-<purpose>-role-<account>-<region>.
_CDK_BOOTSTRAP = re.compile(
    r"^cdk-[a-z0-9]{1,10}-(cfn-exec|deploy|file-publishing|image-publishing|lookup)-role-"
)


def patterns_from_env() -> tuple[str, ...]:
    """Return the extra patterns named in ``ACQUIREKIT_EXPECTED_ROLES``."""
    raw = os.environ.get(EXPECTED_ROLES_ENV, "")
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def is_expected_role(role_name: str, role_arn: str, extra_patterns: Iterable[str] = ()) -> bool:
    """True for a role that exists in every account by design (see the module docstring)."""
    if any(marker in role_arn for marker in _EXPECTED_PATH_MARKERS):
        return True
    if _CDK_BOOTSTRAP.match(role_name):
        return True
    patterns = (*_EXPECTED_NAME_PATTERNS, *extra_patterns)
    return any(fnmatchcase(role_name, pattern) for pattern in patterns)


def summarize_names(names: Iterable[str], limit: int = 20) -> str:
    """Join sorted names for a summary entry; the tail is counted, not listed."""
    ordered = sorted(set(names))
    shown = ", ".join(ordered[:limit])
    return shown + (f" and {len(ordered) - limit} more" if len(ordered) > limit else "")
