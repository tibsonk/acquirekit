"""AgentCore agent plus Lambda-backed action group tools."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from aws_cdk import CfnOutput, Duration, Stack, Tags
from aws_cdk import aws_bedrock as bedrock
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from constructs import Construct

REPO_ROOT = Path(__file__).resolve().parents[3]
AGENT_CONFIG = REPO_ROOT / "src" / "agent" / "agent_config.json"
SYSTEM_PROMPT = REPO_ROOT / "src" / "agent" / "prompts" / "system_prompt.txt"
LAYER_DIR = Path(
    os.environ.get("ACQUIREKIT_LAYER_DIR", str(REPO_ROOT / "deploy" / "build" / "layer"))
)

# action group name -> (lambda function name, handler module, timeout s, memory MB)
TOOLS: dict[str, tuple[str, str, int, int]] = {
    "DiscoveryTools": ("acquirekit-discovery", "discovery", 900, 1024),
    "SecurityAssessment": ("acquirekit-security", "security", 300, 512),
    "ConflictDetection": ("acquirekit-conflicts", "conflicts", 300, 512),
    "MergePlan": ("acquirekit-merge-plan", "merge_plan", 600, 512),
    "IntegrationTracker": ("acquirekit-tracker", "tracker", 300, 512),
}

_CODE_EXCLUDES = [
    "/.git",
    "/.venv",
    "/deploy",
    "/docs",
    "/tests",
    "/outputs",
    "/Project_Docs",
    "**/__pycache__",
    "*.egg-info",
    ".*",
]


class AgentStack(Stack):
    """Lambda tools, a dependency layer, and the Bedrock agent."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        agent_role: iam.IRole,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        config = json.loads(AGENT_CONFIG.read_text(encoding="utf-8"))

        # Built by deploy/scripts/deploy_agent.sh (pip install into python/).
        layer = lambda_.LayerVersion(
            self,
            "DependenciesLayer",
            code=lambda_.Code.from_asset(str(LAYER_DIR)),
            compatible_runtimes=[lambda_.Runtime.PYTHON_3_11],
            description="AcquireKit Python dependencies",
        )
        code = lambda_.Code.from_asset(str(REPO_ROOT), exclude=_CODE_EXCLUDES)

        functions: dict[str, lambda_.Function] = {}
        for group, (fn_name, module, timeout, memory) in TOOLS.items():
            fn = lambda_.Function(
                self,
                f"{module.title().replace('_', '')}Fn",
                function_name=fn_name,
                runtime=lambda_.Runtime.PYTHON_3_11,
                handler=f"src.agent.tools.{module}.lambda_handler",
                code=code,
                layers=[layer],
                role=agent_role,
                timeout=Duration.seconds(timeout),
                memory_size=memory,
                environment={"ACQUIREKIT_MODEL_ID": config["foundationModel"]},
            )
            fn.add_permission(
                f"Invoke{module}",
                principal=iam.ServicePrincipal("bedrock.amazonaws.com"),
                action="lambda:InvokeFunction",
                source_account=self.account,
            )
            functions[group] = fn

        action_groups = [
            bedrock.CfnAgent.AgentActionGroupProperty(
                action_group_name=g["actionGroupName"],
                description=g["description"],
                action_group_state="ENABLED",
                action_group_executor=bedrock.CfnAgent.ActionGroupExecutorProperty(
                    lambda_=functions[g["actionGroupName"]].function_arn
                ),
                function_schema=bedrock.CfnAgent.FunctionSchemaProperty(
                    functions=[
                        bedrock.CfnAgent.FunctionProperty(
                            name=f["name"],
                            description=f["description"],
                            parameters={
                                k: bedrock.CfnAgent.ParameterDetailProperty(
                                    type=v["type"],
                                    required=v["required"],
                                    description=v["description"],
                                )
                                for k, v in f["parameters"].items()
                            },
                        )
                        for f in g["functionSchema"]["functions"]
                    ]
                ),
            )
            for g in config["actionGroups"]
        ]

        self.agent = bedrock.CfnAgent(
            self,
            "Agent",
            agent_name=config["agentName"],
            description=config["description"],
            agent_resource_role_arn=agent_role.role_arn,
            foundation_model=config["foundationModel"],
            instruction=SYSTEM_PROMPT.read_text(encoding="utf-8"),
            idle_session_ttl_in_seconds=config["idleSessionTTLInSeconds"],
            action_groups=action_groups,
            auto_prepare=True,
        )

        Tags.of(self).add("Project", "AcquireKit")
        CfnOutput(self, "AgentId", value=self.agent.attr_agent_id)
