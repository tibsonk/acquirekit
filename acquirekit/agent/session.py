"""Common STS AssumeRole session manager for cross-account access.

All AWS API calls in AcquireKit Module 1 (Discovery) flow through this
module so that role assumption, ExternalId handling, session expiry, and
client construction are centralized in one place. See the design document
(`docs/specs/module-1-discovery/design.md` §"Component 1") and EARS
Requirements 1.1–1.9 / 10.3 for the full contract.

Key invariants enforced here:

* Only this module calls ``sts:AssumeRole`` (Req 1.2).
* Every produced ``boto3`` client is configured with the standard
  retry policy ``{"mode": "adaptive", "max_attempts": N}`` (Req 1.6). N is 5 unless
  ``ACQUIREKIT_MAX_ATTEMPTS`` says otherwise.
* ``account_id`` is the value returned by ``sts:GetCallerIdentity`` after
  a successful assumption — not parsed from the role ARN — which is the
  authoritative source per Req 10.3 / Property 7 (account-id consistency).
* The ``external_id``, ``aws_session_token``, ``aws_secret_access_key``,
  and ``aws_access_key_id`` are never written to log records by this
  module (Req 1.9 / 11.4 / 11.5 / Property 8). On every successful
  assumption the values are also registered with the
  :mod:`acquirekit.agent.logging_config` redaction filter so that any
  accidental log emission downstream is replaced with ``"<redacted>"``.

This file implements the core of task 3.1 plus the input validation from
task 3.4 (role ARN regex + non-empty ExternalId) so that downstream tests
are not blocked.
"""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from acquirekit.agent.errors import STSAssumeRoleError
from acquirekit.agent.logging_config import register_secret

# Per Req 10.1 / 10.5 and the design's Function 1 preconditions, a valid
# IAM role ARN matches this pattern. We validate at the SessionManager
# boundary (task 3.4) so that bad input is rejected before any AWS API is
# called.
_ROLE_ARN_RE = re.compile(r"^arn:aws:iam::\d{12}:role/.+$")

# Default look-ahead skew for credential refresh (Req 1.4). 300 seconds
# matches the design's "within 5 minutes of expiry" rule.
_DEFAULT_SKEW_SECONDS = 300

# Default STS session lifetime (Req 1.1). 3600 seconds is the maximum
# guaranteed by the cross-account role's trust policy and the design's
# stated 1-hour ceiling.
_ASSUME_DURATION_SECONDS = 3600

_DEFAULT_MAX_ATTEMPTS = 5


def _max_attempts() -> int:
    """Retry budget: ``ACQUIREKIT_MAX_ATTEMPTS`` (positive integer) or 5."""
    raw = os.environ.get("ACQUIREKIT_MAX_ATTEMPTS", "").strip()
    if not raw:
        return _DEFAULT_MAX_ATTEMPTS
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        raise ValueError(f"ACQUIREKIT_MAX_ATTEMPTS must be a positive integer, got {raw!r}")
    return value


# Adaptive boto3 retry configuration applied to every produced client
# (Req 1.6). Adaptive mode adds client-side rate limiting, which matters when
# discovery fans out over many services and regions. Centralized here so
# collectors cannot accidentally bypass it.
# ``connect_timeout`` is 10 s (botocore default 60 s) so an unreachable Region endpoint
# fails fast.
_CLIENT_RETRY_CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": _max_attempts()}, connect_timeout=10
)


def _now_utc() -> datetime:
    """Return the current UTC time as a timezone-aware ``datetime``.

    Wrapped in a helper so unit tests can monkeypatch it deterministically.
    STS ``Credentials.Expiration`` is always timezone-aware (UTC), so we
    keep ``now`` timezone-aware to make the comparison total.
    """

    return datetime.now(UTC)


class SessionManager:
    """Owns the cross-account STS-assumed session and produces boto3 clients.

    Lifecycle:

    1. The caller constructs a ``SessionManager`` (no AWS calls yet).
    2. The caller invokes :meth:`assume` exactly once with the cross-account
       role ARN and ExternalId. On success this manager caches:

       * the temporary ``Credentials`` dict,
       * the ``Expiration`` ``datetime``,
       * the account ID returned by ``sts:GetCallerIdentity``,
       * the ``role_arn`` and ``external_id`` for later refreshes.

    3. Subsequent :meth:`client` calls return per-``(service, region)``
       cached clients signed with the assumed credentials. When the
       credentials are within ``skew_seconds`` (default 300) of expiry,
       :meth:`client` transparently re-assumes the role and rebuilds the
       client cache.

    The class is intentionally small and synchronous. It is the only place
    in Module 1 that calls ``sts:AssumeRole`` (Req 1.2).

    Thread-safety: not thread-safe. The MVP design (`design.md` §"Component 2")
    runs collectors sequentially, so a lock is unnecessary here. Adding
    concurrency would require gating ``assume``/``client`` with a ``Lock``.

    Reactive refresh on ``ExpiredToken`` (Req 1.5)
    ----------------------------------------------
    Proactive refresh in :meth:`client` covers the common case of long-running
    scans, but STS credentials can also be invalidated mid-call (clock skew,
    forced revocation, AssumeRole policy changes). Callers that observe a
    :class:`botocore.exceptions.ClientError` with code ``ExpiredToken`` or
    ``InvalidClientTokenId`` MUST call :meth:`refresh` and retry the failed
    AWS call exactly once. Do not retry more than once — repeated
    ``ExpiredToken`` after a successful refresh indicates a real
    misconfiguration (e.g., wrong role, revoked trust policy) and should
    propagate.

    Recommended caller pattern::

        from botocore.exceptions import ClientError

        try:
            client = session.client("ec2", region="us-east-1")
            client.describe_instances()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in ("ExpiredToken", "InvalidClientTokenId"):
                session.refresh()
                client = session.client("ec2", region="us-east-1")
                client.describe_instances()  # retry exactly once
            else:
                raise
    """

    def __init__(self) -> None:
        # None until ``assume`` succeeds. We use ``None`` as the
        # "uninitialized" sentinel so that property accesses fail loudly
        # (RuntimeError) rather than returning a stale or empty value.
        self._credentials: dict[str, Any] | None = None
        self._expires_at: datetime | None = None
        self._account_id: str | None = None
        # ``role_arn``/``external_id`` are cached so :meth:`client` can
        # transparently refresh credentials without re-asking the caller.
        # Note (Req 1.9 / Property 8): we DO hold ``external_id`` in
        # memory as required for refresh, but it is never logged or
        # serialised. After a successful :meth:`assume`, the ExternalId
        # and the temporary credential values are registered with the
        # :mod:`acquirekit.agent.logging_config` redaction filter so any
        # accidental log emission of these strings is replaced with
        # ``"<redacted>"``.
        self._role_arn: str | None = None
        self._external_id: str | None = None
        self._session_name: str = "AcquireKitDiscovery"
        # Per-(service, region) client cache. Cleared on every successful
        # re-assumption so stale clients can never outlive their creds.
        self._client_cache: dict[tuple[str, str | None], Any] = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def assume(
        self,
        role_arn: str,
        external_id: str,
        session_name: str = "AcquireKitDiscovery",
        *,
        _force: bool = False,
    ) -> None:
        """Perform ``sts:AssumeRole`` against the cross-account role.

        Idempotent: if a previous assumption is still live and the existing
        credentials are not within :data:`_DEFAULT_SKEW_SECONDS` of expiry,
        the existing credentials are reused and no AWS call is made.

        Args:
            role_arn: The cross-account role to assume. Must match
                ``^arn:aws:iam::\\d{12}:role/.+$`` (Req 10.1).
            external_id: The shared secret enforced by the role's trust
                policy. Must be non-empty after stripping whitespace
                (Req 1.7).
            session_name: ``RoleSessionName`` for the STS call. Defaults to
                ``"AcquireKitDiscovery"``.
            _force: Internal flag (keyword-only). When ``True``, bypass the
                idempotency check and unconditionally call
                ``sts:AssumeRole``. Used by :meth:`refresh` to recover from
                reactive ``ExpiredToken``/``InvalidClientTokenId`` errors
                where the cached credentials still appear non-expired
                locally (Req 1.5). Not part of the public contract.

        Raises:
            ValueError: If ``role_arn`` does not match the expected pattern
                or ``external_id`` is empty/whitespace-only. Raised before
                any AWS API call (Req 1.7, 10.2).
            STSAssumeRoleError: If ``sts:AssumeRole`` or
                ``sts:GetCallerIdentity`` fails with any
                :class:`botocore.exceptions.ClientError` (Req 1.8).
        """

        # --- input validation (task 3.4 hoisted into 3.1 to unblock tests)
        if not _ROLE_ARN_RE.match(role_arn):
            # Do NOT include external_id in the message (Req 1.9).
            raise ValueError(f"role_arn does not match expected IAM role ARN pattern: {role_arn!r}")
        if external_id.strip() == "":
            raise ValueError("external_id must be a non-empty, non-whitespace string")

        # --- idempotency: skip the STS round-trip if creds are still live.
        # ``_force=True`` skips this branch so :meth:`refresh` can recover
        # from reactive ``ExpiredToken`` errors where local time-based
        # expiry has not yet kicked in (Req 1.5).
        if (
            not _force
            and self._credentials is not None
            and self._role_arn == role_arn
            and self._external_id == external_id
            and not self.is_expired(_DEFAULT_SKEW_SECONDS)
        ):
            # Refresh session_name only if the caller passed a new one;
            # otherwise nothing to do.
            self._session_name = session_name
            return

        sts = boto3.client("sts", config=_CLIENT_RETRY_CONFIG)
        try:
            response = sts.assume_role(
                RoleArn=role_arn,
                RoleSessionName=session_name,
                ExternalId=external_id,
                DurationSeconds=_ASSUME_DURATION_SECONDS,
            )
        except ClientError as exc:
            # Wrap per Req 1.8. We deliberately do NOT include
            # external_id in the message.
            error_code = exc.response.get("Error", {}).get("Code", "Unknown")
            raise STSAssumeRoleError(
                f"sts:AssumeRole failed for {role_arn} (code={error_code})"
            ) from exc

        creds = response["Credentials"]
        # Cache identity from GetCallerIdentity (Req 10.3 / Property 7).
        # We use a fresh STS client signed with the new temporary creds so
        # the call is attributed to the assumed role rather than the
        # caller's execution role.
        try:
            assumed_sts = boto3.client(
                "sts",
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                config=_CLIENT_RETRY_CONFIG,
            )
            identity = assumed_sts.get_caller_identity()
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "Unknown")
            raise STSAssumeRoleError(
                f"sts:GetCallerIdentity failed after AssumeRole (code={error_code})"
            ) from exc

        # All AWS calls succeeded — commit the new state atomically.
        self._credentials = {
            "AccessKeyId": creds["AccessKeyId"],
            "SecretAccessKey": creds["SecretAccessKey"],
            "SessionToken": creds["SessionToken"],
        }
        self._expires_at = creds["Expiration"]
        self._account_id = identity["Account"]
        self._role_arn = role_arn
        self._external_id = external_id
        self._session_name = session_name
        # Invalidate any clients built against the previous credentials.
        self._client_cache.clear()

        # Register the ExternalId and the freshly-issued temporary
        # credential values with the secret-redacting logger
        # (Req 1.9 / 11.4 / 11.5 / Property 8). After this point any log
        # record produced through ``acquirekit.agent.logging_config.get_logger``
        # will replace these literal values with ``"<redacted>"`` even
        # if a downstream collector accidentally formats them into a
        # message. The ``external_id`` itself MUST stay on the instance
        # so :meth:`refresh` can re-assume the role; this registration
        # is the defence-in-depth that makes that storage safe.
        register_secret(external_id)
        register_secret(creds["SessionToken"])
        register_secret(creds["SecretAccessKey"])
        register_secret(creds["AccessKeyId"])

    def client(self, service: str, region: str | None = None) -> Any:
        """Return a ``boto3`` client signed with the assumed credentials.

        If credentials are within :data:`_DEFAULT_SKEW_SECONDS` of expiry,
        a fresh ``sts:AssumeRole`` is performed before the client is built
        (Req 1.4). The returned client carries the standard retry
        configuration from :data:`_CLIENT_RETRY_CONFIG` (Req 1.6).

        Per-``(service, region)`` clients are cached for the lifetime of a
        set of credentials. The cache is invalidated on every successful
        re-assumption.

        Args:
            service: A valid boto3 service name (e.g., ``"ec2"``, ``"s3"``,
                ``"iam"``).
            region: A valid AWS region code, or ``None`` for global
                services (``iam``, ``s3`` list-buckets, ``ce``,
                ``organizations``).

        Returns:
            A ``boto3`` low-level client.

        Raises:
            RuntimeError: If :meth:`assume` was never called.
            STSAssumeRoleError: If a refresh assumption fails.
        """

        if self._credentials is None:
            raise RuntimeError("session not assumed")

        # Refresh creds if we're inside the skew window. We re-use the
        # cached role_arn/external_id from the previous successful assume.
        if self.is_expired(_DEFAULT_SKEW_SECONDS):
            assert self._role_arn is not None  # invariant: set when creds set
            assert self._external_id is not None
            self.assume(self._role_arn, self._external_id, self._session_name)

        cache_key = (service, region)
        cached = self._client_cache.get(cache_key)
        if cached is not None:
            return cached

        # Mypy/pyright: after the refresh above, _credentials is non-None
        # and contains all three required keys.
        creds = self._credentials
        assert creds is not None
        # service is a runtime string; boto3-stubs only types literal service names.
        client = boto3.client(  # type: ignore[call-overload]
            service,
            region_name=region,
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            config=_CLIENT_RETRY_CONFIG,
        )
        self._client_cache[cache_key] = client
        return client

    def is_expired(self, skew_seconds: int = _DEFAULT_SKEW_SECONDS) -> bool:
        """Return ``True`` if credentials expire within ``skew_seconds``.

        If :meth:`assume` has never been called (no expiration is on file),
        this method returns ``True`` so that any caller using
        ``if mgr.is_expired(): ...`` reads as "treat the session as not
        usable". The :meth:`client` method enforces the stricter contract
        of raising ``RuntimeError`` when no assumption has occurred.

        Args:
            skew_seconds: Look-ahead window. Defaults to 300 seconds to
                match the design's "within 5 minutes of expiry" rule.

        Returns:
            ``True`` if no session is on file or the remaining lifetime is
            less than ``skew_seconds``; ``False`` otherwise.
        """

        if self._expires_at is None:
            return True
        return (self._expires_at - _now_utc()) < timedelta(seconds=skew_seconds)

    def refresh(self) -> None:
        """Force a fresh ``sts:AssumeRole`` using the cached role/ExternalId.

        This is the reactive counterpart to the proactive refresh in
        :meth:`client`. Callers invoke it after observing a
        :class:`botocore.exceptions.ClientError` whose ``Error.Code`` is
        ``ExpiredToken`` or ``InvalidClientTokenId`` (Req 1.5). Because
        the caller has already proven the cached credentials are no
        longer accepted by AWS, this method bypasses the time-based
        idempotency check in :meth:`assume` and unconditionally performs
        a fresh STS call. On success the per-``(service, region)`` client
        cache is invalidated so the next :meth:`client` call returns a
        client signed with the new credentials.

        Recommended caller pattern::

            from botocore.exceptions import ClientError

            try:
                client = session.client("ec2", region="us-east-1")
                client.describe_instances()
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "")
                if code in ("ExpiredToken", "InvalidClientTokenId"):
                    session.refresh()
                    client = session.client("ec2", region="us-east-1")
                    client.describe_instances()  # retry exactly once
                else:
                    raise

        Callers SHOULD retry the failed call **exactly once** after
        :meth:`refresh` succeeds. A second ``ExpiredToken`` after a
        successful refresh indicates a real configuration problem (wrong
        role, revoked trust policy, clock skew on the host) rather than
        a transient credential expiry, and the original error should
        propagate.

        Raises:
            RuntimeError: If :meth:`assume` has never been called. Without
                a previously-supplied ``role_arn`` and ``external_id``,
                there is nothing to refresh.
            STSAssumeRoleError: If the underlying ``sts:AssumeRole`` or
                ``sts:GetCallerIdentity`` call fails (Req 1.8).
        """

        if self._role_arn is None or self._external_id is None:
            raise RuntimeError("session not assumed")
        # ``_force=True`` so we re-call STS even if our local clock says
        # the cached credentials are still valid — the caller has already
        # observed a server-side rejection.
        self.assume(
            self._role_arn,
            self._external_id,
            self._session_name,
            _force=True,
        )

    # ------------------------------------------------------------------
    # Read-only properties
    # ------------------------------------------------------------------
    @property
    def account_id(self) -> str:
        """The 12-digit account ID of the currently assumed session.

        This is the value returned by ``sts:GetCallerIdentity`` after the
        last successful :meth:`assume` (Req 10.3). It is the authoritative
        account ID — not parsed from the role ARN — and is what the
        scanner records in ``EnvironmentInventory.account_id``
        (Req 10.4 / Property 7).

        Raises:
            RuntimeError: If :meth:`assume` has not been called.
        """

        if self._account_id is None:
            raise RuntimeError("session not assumed")
        return self._account_id

    @property
    def expires_at(self) -> datetime:
        """UTC timestamp when the current credentials expire.

        Raises:
            RuntimeError: If :meth:`assume` has not been called.
        """

        if self._expires_at is None:
            raise RuntimeError("session not assumed")
        return self._expires_at


__all__ = ["SessionManager"]
