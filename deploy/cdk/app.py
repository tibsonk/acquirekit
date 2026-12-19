"""AcquireKit CDK app entrypoint.

Deploys parent-account infrastructure: IAM roles and the Bedrock agent with
its Lambda tools. Reads ACQUIREKIT_REGION and ACQUIREKIT_PARENT_ACCOUNT_ID.
Run ``deploy/scripts/deploy_agent.sh`` rather than calling ``cdk`` directly,
because the Lambda dependency layer must be built first.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import aws_cdk as cdk

sys.path.insert(0, str(Path(__file__).parent))

from stacks.agent_stack import AgentStack  # noqa: E402
from stacks.iam_stack import DEFAULT_MODEL_ID, IamStack  # noqa: E402


def build_app() -> cdk.App:
    """Create the CDK app with both stacks."""
    app = cdk.App()
    env = cdk.Environment(
        account=os.environ.get("ACQUIREKIT_PARENT_ACCOUNT_ID") or os.environ.get("CDK_DEFAULT_ACCOUNT"),
        region=os.environ.get("ACQUIREKIT_REGION", "us-east-1"),
    )
    iam_stack = IamStack(
        app,
        "AcquireKitIam",
        env=env,
        model_id=os.environ.get("ACQUIREKIT_MODEL_ID", DEFAULT_MODEL_ID),
    )
    agent_stack = AgentStack(app, "AcquireKitAgent", env=env, agent_role=iam_stack.agent_role)
    agent_stack.add_dependency(iam_stack)
    return app


if __name__ == "__main__":
    build_app().synth()
