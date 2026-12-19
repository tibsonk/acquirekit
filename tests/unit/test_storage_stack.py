"""Tests for the outputs bucket stack (skipped when aws-cdk-lib or cdk-nag is absent)."""

from __future__ import annotations

import json
from typing import Any

import pytest

pytest.importorskip("aws_cdk")
pytest.importorskip("cdk_nag")

from tests.unit.test_cdk_stacks import synth  # noqa: E402


@pytest.fixture(scope="module")
def storage(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return synth(tmp_path_factory.mktemp("storage"))["AcquireKitStorage"]


def _one(template: dict[str, Any], rtype: str, name: str) -> dict[str, Any]:
    return next(
        r for k, r in template["Resources"].items() if r["Type"] == rtype and k.startswith(name)
    )


def test_kms_key_rotates_and_is_retained(storage: dict[str, Any]) -> None:
    key = _one(storage, "AWS::KMS::Key", "OutputsKey")
    assert key["Properties"]["EnableKeyRotation"] is True
    assert key["DeletionPolicy"] == "Retain"


def test_outputs_bucket_settings(storage: dict[str, Any]) -> None:
    bucket = _one(storage, "AWS::S3::Bucket", "OutputsBucket")
    p = bucket["Properties"]
    sse = p["BucketEncryption"]["ServerSideEncryptionConfiguration"][0]
    assert sse["ServerSideEncryptionByDefault"]["SSEAlgorithm"] == "aws:kms"
    assert "KMSMasterKeyID" in sse["ServerSideEncryptionByDefault"]
    assert sse["BucketKeyEnabled"] is True
    assert p["PublicAccessBlockConfiguration"] == {
        "BlockPublicAcls": True,
        "BlockPublicPolicy": True,
        "IgnorePublicAcls": True,
        "RestrictPublicBuckets": True,
    }
    assert p["VersioningConfiguration"] == {"Status": "Enabled"}
    assert "DestinationBucketName" in p["LoggingConfiguration"]
    rule = p["LifecycleConfiguration"]["Rules"][0]
    assert rule["ExpirationInDays"] == 365
    assert rule["NoncurrentVersionExpiration"]["NoncurrentDays"] == 30
    assert bucket["DeletionPolicy"] == "Retain"


def test_bucket_policy_tls_only_and_kms_only(storage: dict[str, Any]) -> None:
    policy = _one(storage, "AWS::S3::BucketPolicy", "OutputsBucketPolicy")
    stmts = policy["Properties"]["PolicyDocument"]["Statement"]
    text = json.dumps(stmts)
    assert '"aws:SecureTransport": "false"' in text
    assert '"s3:TlsVersion": 1.2' in text
    sids = {s.get("Sid") for s in stmts}
    assert {"DenyNonKmsEncryption", "DenyOtherKmsKeys"} <= sids
    assert all(s["Effect"] == "Deny" for s in stmts)


def test_access_log_bucket_is_private_and_expires(storage: dict[str, Any]) -> None:
    logs = _one(storage, "AWS::S3::Bucket", "AccessLogsBucket")["Properties"]
    assert logs["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] is True
    assert logs["LifecycleConfiguration"]["Rules"][0]["ExpirationInDays"] == 365
