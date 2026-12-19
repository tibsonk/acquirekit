"""AcquireKit CDK app entrypoint.

Deploys parent-account infrastructure: the outputs bucket, IAM roles, the Lambda
tools, and the Amazon Bedrock AgentCore Gateway and Runtime. Reads ACQUIREKIT_REGION and
ACQUIREKIT_PARENT_ACCOUNT_ID from the environment, and these CDK context
values (``-c key=value`` or ``cdk.json``):

* ``acquired_account_ids`` (required): comma-separated 12-digit account IDs
  whose ``AcquireKitReadOnlyRole`` the discovery and tracker tools may assume.
* ``acquired_org_id`` (optional): adds an ``aws:ResourceOrgID`` condition.
* ``permissions_boundary_arn`` (optional): managed policy ARN applied as the
  permissions boundary of every role in every stack.
* ``log_retention_days`` (optional, default 90), ``reserved_concurrency``
  (optional, default unset; a number reserves that many executions per function),
  ``output_retention_days`` (default 365).
* ``agentRuntimeMode`` (optional, ``zip`` by default): ``zip`` ships the agent as an
  AgentCore direct code deployment package built with pip (no Docker). ``container``
  builds the arm64 image from the Dockerfile and needs Docker or a compatible engine.
* ``runtime_jwt_discovery_url`` and ``runtime_jwt_allowed_clients`` (optional, set
  both): require a JWT (for example from Cognito) to invoke the Runtime instead of
  IAM SigV4. The Gateway always uses IAM; only the Runtime calls it.

cdk-nag AwsSolutions checks run on every synth. Run
``deploy/scripts/deploy_agent.sh`` rather than calling ``cdk`` directly.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import aws_cdk as cdk
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from cdk_nag import AwsSolutionsChecks

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from stacks.agent_stack import AgentStack  # noqa: E402
from stacks.agentcore_stack import DEFAULT_RUNTIME_MODE, AgentCoreStack  # noqa: E402
from stacks.iam_stack import DEFAULT_MODEL_ID, IamStack, parse_account_ids  # noqa: E402
from stacks.storage_stack import DEFAULT_RETENTION_DAYS, StorageStack  # noqa: E402

from acquirekit.agent import tool_schemas  # noqa: E402

# Feature flags this app relies on (also honoured when tests build the app).
FEATURE_FLAGS = {
    # Grant S3 log delivery with a bucket policy instead of ACLs.
    "@aws-cdk/aws-s3:serverAccessLogsUseBucketPolicy": True,
    # Keep CloudFormation exports between stacks (the current behaviour).
    "@aws-cdk/core:defaultCrossStackReferences": "strong",
}


# log_retention_days values the app accepts.
_RETENTION = {
    7: logs.RetentionDays.ONE_WEEK,
    30: logs.RetentionDays.ONE_MONTH,
    90: logs.RetentionDays.THREE_MONTHS,
    180: logs.RetentionDays.SIX_MONTHS,
    365: logs.RetentionDays.ONE_YEAR,
    731: logs.RetentionDays.TWO_YEARS,
    3653: logs.RetentionDays.TEN_YEARS,
}


def _context(app: cdk.App, key: str, default: Any = None) -> Any:
    value = app.node.try_get_context(key)
    return default if value in (None, "") else value


def build_app(context: dict[str, Any] | None = None) -> cdk.App:
    """Create the CDK app: storage, IAM, tools (agent) and AgentCore stacks."""
    app = cdk.App(context={**FEATURE_FLAGS, **(context or {})})
    env = cdk.Environment(
        account=os.environ.get("ACQUIREKIT_PARENT_ACCOUNT_ID")
        or os.environ.get("CDK_DEFAULT_ACCOUNT"),
        region=os.environ.get("ACQUIREKIT_REGION", "us-east-1"),
    )
    storage = StorageStack(
        app,
        "AcquireKitStorage",
        env=env,
        retention_days=int(_context(app, "output_retention_days", DEFAULT_RETENTION_DAYS)),
    )
    model_id = os.environ.get("ACQUIREKIT_MODEL_ID", DEFAULT_MODEL_ID)
    iam_stack = IamStack(
        app,
        "AcquireKitIam",
        env=env,
        acquired_account_ids=parse_account_ids(_context(app, "acquired_account_ids")),
        acquired_org_id=_context(app, "acquired_org_id"),
        model_id=model_id,
    )
    retention_days = int(_context(app, "log_retention_days", 90))
    if retention_days not in _RETENTION:
        raise ValueError(f"log_retention_days must be one of {sorted(_RETENTION)}")
    reserved = _context(app, "reserved_concurrency")
    agent_stack = AgentStack(
        app,
        "AcquireKitAgent",
        env=env,
        gateway_role=iam_stack.gateway_role,
        function_roles=dict(iam_stack.function_roles),
        output_bucket=storage.bucket,
        output_key=storage.key,
        log_retention=_RETENTION[retention_days],
        reserved_concurrency=int(reserved) if reserved is not None else None,
    )
    jwt_clients = [
        c.strip()
        for c in str(_context(app, "runtime_jwt_allowed_clients", "")).split(",")
        if c.strip()
    ]
    agentcore_stack = AgentCoreStack(
        app,
        "AcquireKitAgentCore",
        env=env,
        gateway_role=iam_stack.gateway_role,
        functions=agent_stack.functions,
        tools=tool_schemas.load(),
        guardrail_arn=agent_stack.guardrail.attr_guardrail_arn,
        guardrail_id=agent_stack.guardrail.attr_guardrail_id,
        guardrail_version=agent_stack.guardrail_version.attr_version,
        model_id=model_id,
        alarm_topic=agent_stack.alarm_topic,
        runtime_mode=str(_context(app, "agentRuntimeMode", DEFAULT_RUNTIME_MODE)),
        runtime_jwt_discovery_url=_context(app, "runtime_jwt_discovery_url"),
        runtime_jwt_allowed_clients=jwt_clients,
    )
    # Stack order (storage, iam -> agent -> agentcore) follows from the cross-stack references.

    boundary = _context(app, "permissions_boundary_arn")
    if boundary:
        for stack in (storage, iam_stack, agent_stack, agentcore_stack):
            iam.PermissionsBoundary.of(stack).apply(
                iam.ManagedPolicy.from_managed_policy_arn(stack, "PermissionsBoundary", boundary)
            )
    cdk.Validations.of(app).add_plugins(
        AwsSolutionsChecks(app, verbose=True, write_suppressions_to_cloud_formation=True)
    )
    return app


if __name__ == "__main__":
    build_app().synth()
