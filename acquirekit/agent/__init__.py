"""Agent package: tools, prompts, and shared session management.

Re-exports the module-level fatal error types, the read-only verb
classification helpers, and the secret-redacting logger configuration so
callers can use the short ``from acquirekit.agent import ...`` import path.

* :mod:`acquirekit.agent.errors` — fatal error types raised by the discovery
  scanner (:class:`STSAssumeRoleError`, :class:`RegionEnumerationError`,
  :class:`OutputWriteError`).
* :mod:`acquirekit.agent.verbs` — read-only / mutating verb prefix sets and the
  :func:`is_read_only_verb` helper that enforces Requirements 6.1 / 6.2
  (Property 1 — read-only invariant).
* :mod:`acquirekit.agent.logging_config` — :class:`SecretRedactingFilter`,
  :func:`get_logger`, and :func:`register_secret` that enforce
  Requirements 1.9 / 11.4 / 11.5 (Property 8 — no secret leakage).
"""

from acquirekit.agent.errors import (
    OutputWriteError,
    RegionEnumerationError,
    STSAssumeRoleError,
)
from acquirekit.agent.logging_config import (
    SecretRedactingFilter,
    get_logger,
    register_secret,
)
from acquirekit.agent.verbs import (
    MUTATING_VERBS,
    READ_ONLY_VERBS,
    is_read_only_verb,
)

__all__ = [
    "MUTATING_VERBS",
    "OutputWriteError",
    "READ_ONLY_VERBS",
    "RegionEnumerationError",
    "STSAssumeRoleError",
    "SecretRedactingFilter",
    "get_logger",
    "is_read_only_verb",
    "register_secret",
]
