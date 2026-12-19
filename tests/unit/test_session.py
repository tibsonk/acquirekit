"""Unit tests for the cross-account ``SessionManager``.

These tests cover task 3.5 in the Module 1 (Discovery) implementation
plan and exercise the contract from ``design.md`` §"Component 1" plus
the EARS acceptance criteria 1.1, 1.4, 1.6, 1.7, 1.8, 10.3, 11.4, 11.5.

The mocked STS endpoint is provided by :func:`moto.mock_aws` (the
unified entrypoint introduced in moto 5.x). moto returns a deterministic
12-digit account id (``"123456789012"``) and a 1-hour expiration for
every ``AssumeRole`` call, which is enough to test the success path.
For the more delicate behaviours (proactive refresh on expiry, mapping
of ``AccessDenied`` to :class:`STSAssumeRoleError`) the tests
monkeypatch ``boto3.client`` or :func:`acquirekit.agent.session._now_utc` so
the assertions stay deterministic and never depend on wall-clock time.

**Validates: Property 5 (ExternalId enforcement), Property 7 (account-id
consistency), Property 8 (no secret leakage)**
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from acquirekit.agent import logging_config
from acquirekit.agent import session as session_mod
from acquirekit.agent.errors import STSAssumeRoleError
from acquirekit.agent.logging_config import (
    get_logger,
    register_secret,
)
from acquirekit.agent.session import SessionManager

# ---------------------------------------------------------------------------
# Constants and helpers
# ---------------------------------------------------------------------------

# moto auto-creates this trust-able role; the trailing 12-digit account ID
# matches moto's default mocked account.
_MOTO_ACCOUNT_ID = "123456789012"
_VALID_ROLE_ARN = f"arn:aws:iam::{_MOTO_ACCOUNT_ID}:role/AcquireKitReadOnlyRole"
_VALID_EXTERNAL_ID = "test-external-id-please-redact"


@pytest.fixture(autouse=True)
def _reset_secret_registry() -> None:
    """Empty the redaction registry between tests.

    The ``SecretRedactingFilter`` keeps a module-level registry of
    secrets to scrub. To prevent state leaking between tests (e.g., a
    previously-registered ``aws_session_token`` causing an unrelated
    test's log assertion to find ``"<redacted>"`` instead of the
    expected text), we clear the registry before every test. Production
    code MUST NOT call this — it would re-expose every previously
    redacted value — but tests are the explicit exception.
    """

    logging_config._clear_secrets_for_tests()
    yield
    logging_config._clear_secrets_for_tests()


# ---------------------------------------------------------------------------
# (a) Successful assume populates account_id from sts:GetCallerIdentity
#     — Property 7 (account-id consistency), Req 1.1, 10.3
# ---------------------------------------------------------------------------


@mock_aws
def test_assume_populates_account_id_from_get_caller_identity() -> None:
    """After a successful assume, ``account_id`` reflects GetCallerIdentity.

    The contract (Req 10.3) is that the SessionManager's ``account_id``
    is the value returned by ``sts:GetCallerIdentity`` after the
    AssumeRole call — *not* parsed from the role ARN. moto's default
    mocked account is ``"123456789012"``, which is also the 12-digit
    segment embedded in our test role ARN, so a passing test here is
    consistent with both sources.
    """

    mgr = SessionManager()
    mgr.assume(_VALID_ROLE_ARN, _VALID_EXTERNAL_ID)

    assert mgr.account_id == _MOTO_ACCOUNT_ID
    # And the credentials are live — no expiry within the next minute.
    assert not mgr.is_expired(skew_seconds=60)


# ---------------------------------------------------------------------------
# (b) is_expired returns True when within 300s of expiration
#     — Req 1.4
# ---------------------------------------------------------------------------


@mock_aws
def test_is_expired_returns_true_within_skew_window(monkeypatch: pytest.MonkeyPatch) -> None:
    """``is_expired(300)`` must be True when within 300s of expiration.

    moto returns a 1-hour STS expiration. We monkeypatch ``_now_utc`` to
    advance "now" to 200 seconds before the cached ``Expiration``, which
    falls inside the 300-second skew window — so ``is_expired(300)``
    must report True. As a control, we also assert that with a smaller
    100-second skew window the same instant reports False.
    """

    mgr = SessionManager()
    mgr.assume(_VALID_ROLE_ARN, _VALID_EXTERNAL_ID)

    # Snapshot the real expiration AFTER assume succeeded so the moto
    # value is what we anchor "now" against.
    expires_at = mgr.expires_at

    # 200 seconds before expiration → inside a 300s window, outside 100s.
    near_expiry = expires_at - timedelta(seconds=200)
    monkeypatch.setattr(session_mod, "_now_utc", lambda: near_expiry)

    assert mgr.is_expired(skew_seconds=300) is True
    assert mgr.is_expired(skew_seconds=100) is False

    # And well before expiration → never expired regardless of skew.
    far_from_expiry = expires_at - timedelta(seconds=2000)
    monkeypatch.setattr(session_mod, "_now_utc", lambda: far_from_expiry)
    assert mgr.is_expired(skew_seconds=300) is False


# ---------------------------------------------------------------------------
# (c) client() automatically re-assumes when credentials are expired
#     — Req 1.4
# ---------------------------------------------------------------------------


@mock_aws
def test_client_re_assumes_when_expired(monkeypatch: pytest.MonkeyPatch) -> None:
    """``client()`` must trigger a fresh AssumeRole when credentials expire.

    We assume once, then advance the clock past the cached expiration so
    ``is_expired(300)`` returns True. We wrap the real ``boto3.client``
    factory used inside ``session.py`` with a counter so we can observe
    a *second* ``sts:AssumeRole`` call kicked off by ``client()``.
    """

    mgr = SessionManager()
    mgr.assume(_VALID_ROLE_ARN, _VALID_EXTERNAL_ID)

    expires_at = mgr.expires_at

    # Track every call to boto3.client made *from inside* session.py.
    real_boto3_client = session_mod.boto3.client
    sts_assume_role_calls = {"count": 0}

    def counting_boto3_client(service: str, *args: Any, **kwargs: Any) -> Any:
        client = real_boto3_client(service, *args, **kwargs)
        if service == "sts":
            # Wrap assume_role so we can count invocations regardless of
            # which STS client (the caller's own or the in-module
            # short-lived one) makes the call.
            original_assume_role = client.assume_role

            def counting_assume_role(*a: Any, **kw: Any) -> Any:
                sts_assume_role_calls["count"] += 1
                return original_assume_role(*a, **kw)

            client.assume_role = counting_assume_role  # type: ignore[method-assign]
        return client

    monkeypatch.setattr(session_mod.boto3, "client", counting_boto3_client)

    # Force the SessionManager to think we're past expiry.
    past_expiry = expires_at + timedelta(seconds=10)
    monkeypatch.setattr(session_mod, "_now_utc", lambda: past_expiry)

    # Sanity: we ARE expired now.
    assert mgr.is_expired(skew_seconds=300) is True

    # Asking for a client should trigger a fresh AssumeRole.
    ec2 = mgr.client("ec2", region="us-east-1")

    assert sts_assume_role_calls["count"] >= 1, (
        "client() must reactively re-assume when credentials are expired"
    )
    # And the returned client is functional.
    assert ec2.meta.service_model.service_name == "ec2"


# ---------------------------------------------------------------------------
# (d) Empty/whitespace ExternalId raises before any STS call — Property 5
#     — Req 1.7
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_external_id", ["", "   ", "\t\n", " "])
def test_empty_external_id_raises_before_sts_call(
    monkeypatch: pytest.MonkeyPatch,
    bad_external_id: str,
) -> None:
    """Empty / whitespace ExternalId must raise before any AWS API call.

    Property 5 requires the ExternalId check to be hoisted ahead of any
    ``sts:AssumeRole`` invocation. We wrap ``boto3.client`` to detect
    *any* AWS client construction during the call; if it happens, the
    test fails — proving the validation guard is structurally before
    the network round-trip.
    """

    sts_client_constructed = {"flag": False}

    real_boto3_client = session_mod.boto3.client

    def detecting_client(service: str, *args: Any, **kwargs: Any) -> Any:
        if service == "sts":
            sts_client_constructed["flag"] = True
        return real_boto3_client(service, *args, **kwargs)

    monkeypatch.setattr(session_mod.boto3, "client", detecting_client)

    mgr = SessionManager()
    with pytest.raises(ValueError):
        mgr.assume(_VALID_ROLE_ARN, bad_external_id)

    assert sts_client_constructed["flag"] is False, (
        "ExternalId validation must run before any STS client is constructed"
    )


# ---------------------------------------------------------------------------
# (e) AssumeRole AccessDenied surfaces as STSAssumeRoleError
#     — Req 1.8
# ---------------------------------------------------------------------------


def test_assume_role_access_denied_surfaces_as_sts_assume_role_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``AccessDenied`` from STS must surface as :class:`STSAssumeRoleError`.

    moto does not, by default, emit AccessDenied for AssumeRole calls
    against an arbitrary role ARN, so we directly patch ``boto3.client``
    to return an STS stub whose ``assume_role`` raises a real
    :class:`ClientError` with ``Code=AccessDenied``. This is the same
    error shape boto3 would surface in production.
    """

    access_denied = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "User is not authorized to perform: sts:AssumeRole",
            }
        },
        "AssumeRole",
    )

    class _RaisingStsClient:
        def assume_role(self, **_kwargs: Any) -> Any:
            raise access_denied

        def get_caller_identity(self) -> Any:  # pragma: no cover - guard only
            raise AssertionError("get_caller_identity must not be called when AssumeRole fails")

    def fake_boto3_client(service: str, *args: Any, **kwargs: Any) -> Any:
        if service == "sts":
            return _RaisingStsClient()
        raise AssertionError(f"unexpected boto3.client call for service={service!r}")

    monkeypatch.setattr(session_mod.boto3, "client", fake_boto3_client)

    mgr = SessionManager()
    with pytest.raises(STSAssumeRoleError) as excinfo:
        mgr.assume(_VALID_ROLE_ARN, _VALID_EXTERNAL_ID)

    # The wrapped exception should preserve the underlying ClientError as
    # its cause, and the wrapper message should mention the error code so
    # operators can triage without inspecting the chained exception.
    assert excinfo.value.__cause__ is access_denied
    assert "AccessDenied" in str(excinfo.value)


# ---------------------------------------------------------------------------
# (f) Every produced client carries the standard retry config — Req 1.6
# ---------------------------------------------------------------------------


@mock_aws
def test_every_client_carries_adaptive_retry_config() -> None:
    """Every ``client()`` must carry ``retries={mode:adaptive, max_attempts:5}``.

    Req 1.6 mandates a uniform retry policy across every produced
    client. botocore normalises the input ``max_attempts: N`` into
    ``total_max_attempts: N + 1`` (original request + N retries) the
    moment the value is set on a :class:`botocore.config.Config`
    instance, so the literal dict the user passes is not what shows up
    on the resolved client. We therefore assert the contract via the
    only stable surface botocore exposes: ``retries["mode"] ==
    "adaptive"`` and the resolved retry budget is 5 retries
    (``total_max_attempts == 6``).

    The check is done across regional + cross-region + global clients
    to confirm the policy is applied everywhere, not only on the first
    cached client.
    """

    mgr = SessionManager()
    mgr.assume(_VALID_ROLE_ARN, _VALID_EXTERNAL_ID)

    def _assert_standard_5(retries: dict[str, Any] | None, label: str) -> None:
        assert retries is not None, f"{label}: retries config missing"
        assert retries.get("mode") == "adaptive", (
            f"{label}: retries.mode != 'adaptive': {retries!r}"
        )
        # botocore stores either the user-provided ``max_attempts`` (5)
        # or the resolved ``total_max_attempts`` (5 + 1 == 6). Accept
        # whichever form the SDK happened to materialise.
        if "max_attempts" in retries:
            assert retries["max_attempts"] == 5, f"{label}: retries.max_attempts != 5: {retries!r}"
        else:
            assert retries.get("total_max_attempts") == 6, (
                f"{label}: retries.total_max_attempts != 6: {retries!r}"
            )

    # (1) Source-of-truth: the module-level retry Config the
    # SessionManager applies to every client.
    _assert_standard_5(
        session_mod._CLIENT_RETRY_CONFIG.retries,
        label="_CLIENT_RETRY_CONFIG",
    )

    # (2) Every produced client carries the same policy.
    for service, region in (
        ("ec2", "us-east-1"),
        ("ec2", "us-west-2"),
        ("iam", None),
        ("s3", "us-east-1"),
    ):
        client = mgr.client(service, region=region)
        _assert_standard_5(
            client.meta.config.retries,
            label=f"client({service}, region={region!r})",
        )


# ---------------------------------------------------------------------------
# Property 8 — registered secrets are redacted from log output
#     — Req 1.9, 11.4, 11.5
# ---------------------------------------------------------------------------


def test_registered_secrets_are_redacted_from_log_output() -> None:
    """Logging a registered secret produces ``<redacted>`` in the output.

    Property 8 ("no secret leakage") requires that ExternalId and STS
    session token values, once registered with the redaction filter,
    are scrubbed from every subsequent log record at every level
    (DEBUG and above). This is the defensive backstop that makes
    storing the ExternalId in memory (required by ``refresh()``) safe.

    We don't go through ``SessionManager.assume`` here because that
    path requires moto's STS, which would also exercise (a)–(f). This
    test exercises the redaction contract in isolation: register two
    secrets, log them via ``get_logger("test")``, and assert the
    captured handler output contains ``"<redacted>"`` and none of the
    raw secret values.
    """

    fake_external_id = "EXTERNAL-ID-MUST-NOT-LEAK-12345"
    fake_session_token = "FQoGZXIvYXdzEPP//FAKE/SESSION/TOKEN/REDACT-ME"

    register_secret(fake_external_id)
    register_secret(fake_session_token)

    logger = get_logger("acquirekit.test.session.redaction")
    logger.setLevel(logging.DEBUG)

    # Attach an in-memory handler so we can inspect the formatted output.
    captured: list[str] = []

    class _CapturingHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured.append(self.format(record))

    handler = _CapturingHandler(level=logging.DEBUG)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    try:
        # %s interpolation path
        logger.debug("AssumeRole succeeded with external_id=%s", fake_external_id)
        # f-string / pre-formatted path
        logger.info(f"Session token issued: {fake_session_token}")
        # Mixed credential field-name literal (always scrubbed)
        logger.warning("creds dict was {'aws_session_token': %r}", fake_session_token)
    finally:
        logger.removeHandler(handler)

    joined = "\n".join(captured)

    assert fake_external_id not in joined, (
        f"Registered ExternalId leaked into log output: {joined!r}"
    )
    assert fake_session_token not in joined, (
        f"Registered SessionToken leaked into log output: {joined!r}"
    )
    assert "<redacted>" in joined, (
        "Expected the redaction placeholder to appear in the captured output"
    )
    # The credential field-name literal itself is also scrubbed.
    assert "aws_session_token" not in joined


def test_max_attempts_is_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACQUIREKIT_MAX_ATTEMPTS", "9")
    assert session_mod._max_attempts() == 9
    monkeypatch.setenv("ACQUIREKIT_MAX_ATTEMPTS", "0")
    with pytest.raises(ValueError, match="ACQUIREKIT_MAX_ATTEMPTS"):
        session_mod._max_attempts()
    monkeypatch.delenv("ACQUIREKIT_MAX_ATTEMPTS")
    assert session_mod._max_attempts() == 5
