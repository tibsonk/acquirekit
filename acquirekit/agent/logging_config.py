"""Secret-redacting logger configuration for AcquireKit Module 1.

This module satisfies Requirements 1.9, 11.4, and 11.5 (Property 8 — "no
secret leakage") by providing a :class:`logging.Filter` that scrubs known
credential field names and registered secret values from every log record
before the formatter runs, at every level (DEBUG and above).

The filter scrubs two distinct kinds of strings:

1. **Credential field-name literals** — the strings ``aws_session_token``,
   ``aws_secret_access_key``, and ``aws_access_key_id``. Even though
   :class:`SessionManager` does not log these field names today, defending
   against accidental future logging (e.g., a debug ``repr`` of a boto3
   credentials object) is part of the Module 1 contract. The filter
   replaces the literal field-name strings with ``"<redacted>"`` wherever
   they appear in the formatted message.

2. **Registered secret values** — at runtime, the :class:`SessionManager`
   (or any caller) registers the actual ExternalId and the temporary
   ``SessionToken`` / ``SecretAccessKey`` / ``AccessKeyId`` values via
   :func:`register_secret`. The filter then scrubs those values from every
   subsequent log record. This is the mechanism that closes Requirement
   1.9 / 11.5 — even if a downstream collector accidentally logs an
   exception that contains a credential value, the filter will redact it.

Usage::

    from acquirekit.agent.logging_config import get_logger, register_secret

    logger = get_logger(__name__)

    # On successful AssumeRole:
    register_secret(external_id)
    register_secret(creds["SessionToken"])
    register_secret(creds["SecretAccessKey"])
    register_secret(creds["AccessKeyId"])

    # All subsequent log records are scrubbed at every level.
    logger.debug("Assumed role for account %s", account_id)

The filter is intentionally conservative: it operates on
``record.msg``, ``record.args``, and (as a final safety net) the
formatted output via ``LogRecord.getMessage`` substitution. It never
mutates the secret registry through log records — :func:`register_secret`
is the only public mutation path.

Thread-safety
-------------
The redaction registry is guarded by a module-level :class:`threading.Lock`
so that concurrent collectors can safely register secrets. The
:class:`logging` framework already serialises filter execution per record,
but registration races during early scanner setup are still possible.

Constraints (per task 3.3 wording)
----------------------------------
The task says "Do NOT store the external_id on the ``SessionManager``
instance". Taken literally, that contradicts task 3.2 (``refresh()``
requires the cached ``external_id``). Resolution: ``SessionManager`` MUST
keep ``_external_id`` in memory for refresh, but MUST NOT log it. This
module is the redaction backstop that guarantees the value never leaks
even if a future code path tries to log it.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: The placeholder string substituted in for any redacted value. Kept short
#: and unambiguous so log readers immediately recognise it.
_REDACTED = "<redacted>"

#: Credential field-name literals that are always scrubbed, regardless of
#: whether their values have been registered. Listed in length-descending
#: order so longer field names match before shorter ones (avoids partial
#: collisions with a substring of a longer key).
_FIELD_NAME_LITERALS: tuple[str, ...] = (
    "aws_secret_access_key",
    "aws_session_token",
    "aws_access_key_id",
)

# ---------------------------------------------------------------------------
# Module-level redaction registry
# ---------------------------------------------------------------------------

#: The set of secret values that the filter scrubs from every log record.
#: Stored as a frozenset-of-strings on every read for thread safety.
_secrets: set[str] = set()

#: Guards :data:`_secrets` against concurrent mutation. Reads also acquire
#: the lock briefly to snapshot the registry.
_secrets_lock = threading.Lock()


def register_secret(value: str) -> None:
    """Add ``value`` to the redaction set.

    After registration, every subsequent log record produced through a
    :func:`get_logger`-returned :class:`logging.Logger` will have ``value``
    replaced with ``"<redacted>"`` in its formatted output, at every log
    level (DEBUG and above) — closing Requirements 1.9 / 11.4 / 11.5.

    The call is idempotent: registering the same value twice is a no-op.
    Empty strings and whitespace-only strings are ignored, since matching
    them would corrupt every record's whitespace and produce no
    additional security benefit.

    Args:
        value: The literal secret value to scrub. Typical inputs are the
            ``DiscoveryRequest.external_id``, ``Credentials.SessionToken``,
            ``Credentials.SecretAccessKey``, and ``Credentials.AccessKeyId``
            returned by ``sts:AssumeRole``.
    """

    if not isinstance(value, str):
        # Defensive: register_secret only operates on strings. Callers
        # passing non-strings would otherwise crash inside the filter.
        return
    if value.strip() == "":
        return
    with _secrets_lock:
        _secrets.add(value)


def _snapshot_secrets() -> tuple[str, ...]:
    """Return the current set of registered secrets, longest first.

    Returning a sorted tuple (longest first) means the filter substitutes
    longer secrets before shorter ones, which avoids the pathological case
    where a short secret is a substring of a longer secret and partial
    redaction garbles the output.
    """

    with _secrets_lock:
        snapshot = tuple(_secrets)
    # Sort outside the lock to keep the critical section minimal.
    return tuple(sorted(snapshot, key=len, reverse=True))


def _clear_secrets_for_tests() -> None:
    """Test-only helper that empties the redaction registry.

    Not part of the public API. Tests use this to keep state between cases
    isolated. Production code MUST NOT call this — clearing the registry
    would re-expose every previously redacted value.
    """

    with _secrets_lock:
        _secrets.clear()


# ---------------------------------------------------------------------------
# Filter
# ---------------------------------------------------------------------------


class SecretRedactingFilter(logging.Filter):
    """Logging filter that scrubs known credential strings from every record.

    The filter mutates :attr:`logging.LogRecord.msg` and
    :attr:`logging.LogRecord.args` in place before the formatter runs, so
    every handler attached to the logger sees the redacted form. It always
    returns ``True`` (i.e., it never drops a record) — its only job is to
    sanitise the content.

    Two redaction passes are applied in this order:

    1. **Registered secret values** (longest first). These are the
       ExternalId and STS temporary credential values registered via
       :func:`register_secret`.
    2. **Credential field-name literals**. These are the field-name
       strings themselves (``aws_session_token``, etc.).

    Both passes operate on:

    * ``record.msg`` if it is a string,
    * each element of ``record.args`` if ``args`` is a tuple,
    * each value of ``record.args`` if ``args`` is a mapping
      (``logger.debug("...", {"key": value})`` form).

    Non-string ``msg`` or args are converted to strings via :func:`str`
    before redaction so that, e.g., logging a credential dict still gets
    sanitised. After conversion the filter sets ``record.msg`` to the
    sanitised string and clears ``record.args`` to ``None`` so the
    standard ``LogRecord.getMessage`` formatter does not re-substitute.

    The filter is idempotent on records that contain no secret material:
    such records pass through unchanged.
    """

    name = "AcquireKitSecretRedactingFilter"

    def filter(self, record: logging.LogRecord) -> bool:  # noqa: D401
        """Scrub registered secrets and field-name literals from ``record``.

        Always returns ``True``.
        """

        secrets = _snapshot_secrets()

        # Fast path: nothing registered AND no field-name literals could
        # plausibly appear → still need to check the field names because
        # those are always scrubbed regardless of registration state.
        # We do, however, short-circuit when both msg and args are empty.
        msg = record.msg
        args = record.args

        # If neither the message nor the args contain anything stringy
        # we can leave the record alone.
        if msg is None and not args:
            return True

        # Compute the formatted message once, with args interpolated, so
        # we can sanitise the final output and then store it as a plain
        # string. This handles both ``logger.debug("k=%s", token)`` and
        # ``logger.debug({"k": token})`` styles uniformly.
        try:
            formatted = record.getMessage()
        except Exception:
            # ``getMessage`` can raise if the format string is malformed.
            # Fall back to a best-effort string conversion of msg + args
            # so we still attempt redaction rather than silently leaking.
            formatted = f"{msg!r} args={args!r}"

        sanitised = self._sanitise(formatted, secrets)

        if sanitised != formatted:
            # Replace the record's message with the sanitised string and
            # clear args so the formatter does not re-substitute and
            # un-redact a value during its own ``%`` interpolation.
            record.msg = sanitised
            record.args = None
        else:
            # Even if the formatted body was clean, args may still hold
            # un-redacted secrets that the formatter would otherwise emit
            # if a downstream handler reads them directly. Replace any
            # offending arg with the sanitised form defensively.
            record.args = self._sanitise_args(args, secrets)

        return True

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    @staticmethod
    def _sanitise(text: str, secrets: tuple[str, ...]) -> str:
        """Return ``text`` with every registered secret and field-name
        literal replaced by ``"<redacted>"``.

        The substitution order is:

        1. Registered secrets, longest first (so a short secret that
           happens to be a substring of a longer secret does not
           garble the output).
        2. Field-name literals, longest first.
        """

        if not isinstance(text, str):
            text = str(text)

        for secret in secrets:
            if secret and secret in text:
                text = text.replace(secret, _REDACTED)

        for literal in _FIELD_NAME_LITERALS:
            if literal in text:
                text = text.replace(literal, _REDACTED)

        return text

    @classmethod
    def _sanitise_args(
        cls,
        args: Any,
        secrets: tuple[str, ...],
    ) -> Any:
        """Sanitise ``record.args`` in place and return the new value.

        Handles the three legal shapes of ``LogRecord.args``: ``None``, a
        tuple of positional arguments, or a single mapping.
        """

        if args is None:
            return None

        if isinstance(args, tuple):
            return tuple(cls._sanitise_value(a, secrets) for a in args)

        if isinstance(args, dict):
            return {k: cls._sanitise_value(v, secrets) for k, v in args.items()}

        # Unknown shape — sanitise as a single value.
        return cls._sanitise_value(args, secrets)

    @classmethod
    def _sanitise_value(cls, value: Any, secrets: tuple[str, ...]) -> Any:
        """Sanitise a single argument value.

        Strings are scrubbed in place. Non-strings are converted to a
        string only if they would otherwise stringify to a value
        containing a registered secret; otherwise they are returned
        unchanged so numeric/bool args keep their type for ``%d``/``%s``
        formatters.
        """

        if isinstance(value, str):
            return cls._sanitise(value, secrets)

        rendered = str(value)
        sanitised = cls._sanitise(rendered, secrets)
        if sanitised == rendered:
            return value
        return sanitised


# ---------------------------------------------------------------------------
# Logger factory
# ---------------------------------------------------------------------------

#: Default formatter used by every :func:`get_logger` logger that does not
#: already have a handler installed. Matches the design's "structured
#: logger" guidance: timestamp, level, logger name, message.
_DEFAULT_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"

#: Sentinel attribute set on a :class:`logging.Logger` after the redacting
#: filter has been attached, so :func:`get_logger` can be idempotent.
_FILTER_INSTALLED_ATTR = "_acquirekit_redacting_filter_installed"


def get_logger(name: str) -> logging.Logger:
    """Return a :class:`logging.Logger` with the redacting filter installed.

    Idempotent: subsequent calls with the same ``name`` return the same
    logger instance and do **not** re-install the filter or re-add a
    handler. The redacting filter is attached to the logger itself (not to
    individual handlers) so that any handler — including ones added later
    by application code — automatically inherits the redaction behaviour.

    Args:
        name: The standard :func:`logging.getLogger` name. Callers
            typically pass ``__name__``.

    Returns:
        A :class:`logging.Logger` that scrubs registered secrets and the
        credential field-name literals from every record.
    """

    logger = logging.getLogger(name)

    # Idempotency: ``logging.getLogger`` returns the same instance for
    # repeated calls with the same name, so we record installation state
    # as an attribute on the logger itself.
    if not getattr(logger, _FILTER_INSTALLED_ATTR, False):
        logger.addFilter(SecretRedactingFilter())
        setattr(logger, _FILTER_INSTALLED_ATTR, True)

        # Only configure a handler/formatter if the logger has none of
        # its own AND the root logger has none either. We deliberately
        # avoid clobbering application-level logging configuration —
        # most callers will already have configured the root logger via
        # ``logging.basicConfig`` or a Lambda runtime. When neither the
        # named logger nor the root has handlers, fall back to a
        # sensible default so a fresh CLI invocation prints something.
        if not logger.handlers and not logging.getLogger().handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter(_DEFAULT_FORMAT))
            logger.addHandler(handler)

    return logger


__all__ = [
    "SecretRedactingFilter",
    "get_logger",
    "register_secret",
]
