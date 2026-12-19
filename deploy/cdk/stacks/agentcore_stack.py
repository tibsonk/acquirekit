"""Amazon Bedrock AgentCore: Gateway with the six Lambda tools, and the agent Runtime.

Resources (CloudFormation ``AWS::BedrockAgentCore::*``, CDK L1 in ``aws_bedrockagentcore``):

* ``Gateway``: MCP endpoint with IAM (SigV4) inbound auth. Only the Runtime role may
  call it (``bedrock-agentcore:InvokeGateway`` on this gateway).
* ``GatewayTarget`` x5: the tool Lambdas. The tool schemas come from
  ``acquirekit/agent/gateway_tools.json``. None carries an ``external_id``.
* ``Runtime``: the agent in ``acquirekit/agent/runtime`` with its own least-privilege role.
  The role has no ``sts:AssumeRole``: it cannot reach an acquired account. Only the Lambda
  tools can. Two ways to ship the code, chosen with the CDK context ``agentRuntimeMode``:

  * ``zip`` (default): direct code deployment. ``agent_package.py`` builds a .zip with pip
    (arm64 wheels, no Docker), CDK uploads it to the bootstrap bucket, and the Runtime
    reads it from there (``CodeConfiguration``, ``PYTHON_3_13``).
  * ``container``: the arm64 image from the Dockerfile as an image asset. Needs Docker.
* Optional JWT (for example Cognito) on the Runtime's inbound auth, with the CDK
  context values ``runtime_jwt_discovery_url`` and ``runtime_jwt_allowed_clients``.

Docs checked for this design: docs/architecture/agentcore.md, the AgentCore "Direct code
deployment for Python" guide and the CloudFormation ``AWS::BedrockAgentCore::Runtime``
``CodeConfiguration`` reference.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from aws_cdk import (
    Acknowledgment,
    CfnOutput,
    Duration,
    IgnoreMode,
    Stack,
    Tags,
    Token,
    Validations,
)
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_cloudwatch_actions as cw_actions
from aws_cdk import aws_ecr_assets as ecr_assets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_s3_assets as s3_assets
from aws_cdk import aws_sns as sns
from constructs import Construct
from stacks import agent_package
from stacks.iam_stack import GATEWAY_NAME, invoke_model_statement

REPO_ROOT = Path(__file__).resolve().parents[3]
GATEWAY_TOOLS = REPO_ROOT / "acquirekit" / "agent" / "gateway_tools.json"
DOCKERFILE = "acquirekit/agent/runtime/Dockerfile"
# Runtime names allow letters, digits and underscores only.
RUNTIME_NAME = "acquirekit_agent"
RUNTIME_ROLE_NAME = "AcquireKitAgentCoreRuntimeRole"
RUNTIME_MODES = ("zip", "container")
DEFAULT_RUNTIME_MODE = "zip"

# Docker-ignore rules: the image build context is only what the Dockerfile copies.
IMAGE_CONTEXT = [
    "**",
    "!acquirekit/__init__.py",
    "!acquirekit/agent/__init__.py",
    "!acquirekit/agent/errors.py",
    "!acquirekit/agent/logging_config.py",
    "!acquirekit/agent/verbs.py",
    "!acquirekit/agent/bedrock_config.py",
    "!acquirekit/agent/prompts/system_prompt.txt",
    "!acquirekit/agent/runtime",
    "acquirekit/agent/runtime/__pycache__",
    "acquirekit/agent/runtime/local.py",
    "acquirekit/agent/runtime/client.py",
]


def _schema(node: Mapping[str, Any]) -> agentcore.CfnGatewayTarget.SchemaDefinitionProperty:
    """Convert one JSON-schema node of a tool definition into the CloudFormation property."""
    properties = node.get("properties")
    return agentcore.CfnGatewayTarget.SchemaDefinitionProperty(
        type=node["type"],
        description=node.get("description"),
        properties={k: _schema(v) for k, v in properties.items()} if properties else None,
        required=list(node["required"]) if node.get("required") else None,
    )


class AgentCoreStack(Stack):
    """Gateway, Gateway targets and Runtime."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        gateway_role: iam.IRole,
        functions: Mapping[str, lambda_.IFunction],
        tools: Sequence[Mapping[str, Any]],
        guardrail_arn: str,
        guardrail_id: str,
        guardrail_version: str,
        model_id: str,
        alarm_topic: sns.ITopic,
        runtime_mode: str = DEFAULT_RUNTIME_MODE,
        runtime_jwt_discovery_url: str | None = None,
        runtime_jwt_allowed_clients: Sequence[str] = (),
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if runtime_mode not in RUNTIME_MODES:
            raise ValueError(
                f"agentRuntimeMode must be one of {RUNTIME_MODES}, got {runtime_mode!r}"
            )
        if bool(runtime_jwt_discovery_url) != bool(runtime_jwt_allowed_clients):
            raise ValueError(
                "Set both runtime_jwt_discovery_url and runtime_jwt_allowed_clients, or neither."
            )

        # ---- Gateway and targets -------------------------------------------------------
        self.gateway = agentcore.CfnGateway(
            self,
            "Gateway",
            name=GATEWAY_NAME,
            description="AcquireKit tools: discovery, security, conflicts, landing zone, merge plan, tracker.",
            role_arn=gateway_role.role_arn,
            authorizer_type="AWS_IAM",
            protocol_type="MCP",
        )
        for entry in tools:
            definition = entry["tool"]
            agentcore.CfnGatewayTarget(
                self,
                f"Target{entry['target'].title().replace('-', '')}",
                name=entry["target"],
                description=definition["description"][:200],
                gateway_identifier=self.gateway.attr_gateway_identifier,
                credential_provider_configurations=[
                    agentcore.CfnGatewayTarget.CredentialProviderConfigurationProperty(
                        credential_provider_type="GATEWAY_IAM_ROLE"
                    )
                ],
                target_configuration=agentcore.CfnGatewayTarget.TargetConfigurationProperty(
                    mcp=agentcore.CfnGatewayTarget.McpTargetConfigurationProperty(
                        lambda_=agentcore.CfnGatewayTarget.McpLambdaTargetConfigurationProperty(
                            lambda_arn=functions[entry["target"]].function_arn,
                            tool_schema=agentcore.CfnGatewayTarget.ToolSchemaProperty(
                                inline_payload=[
                                    agentcore.CfnGatewayTarget.ToolDefinitionProperty(
                                        name=definition["name"],
                                        description=definition["description"],
                                        input_schema=_schema(definition["inputSchema"]),
                                    )
                                ]
                            ),
                        )
                    )
                ),
            )

        # ---- Runtime role ----------------------------------------------------------------
        image: ecr_assets.DockerImageAsset | None = None
        package: s3_assets.Asset | None = None
        if runtime_mode == "container":
            image = ecr_assets.DockerImageAsset(
                self,
                "AgentImage",
                directory=str(REPO_ROOT),
                file=DOCKERFILE,
                platform=ecr_assets.Platform.LINUX_ARM64,
                exclude=IMAGE_CONTEXT,
                ignore_mode=IgnoreMode.DOCKER,
            )
        else:
            # Pure Python: pip and zipfile build it, CDK uploads the file.
            package = s3_assets.Asset(self, "AgentPackage", path=str(agent_package.build()))
        arn_prefix = f"arn:aws:bedrock-agentcore:{self.region}:{self.account}"
        log_groups = f"arn:aws:logs:{self.region}:{self.account}:log-group"
        self.runtime_role = iam.Role(
            self,
            "RuntimeRole",
            role_name=RUNTIME_ROLE_NAME,
            description="AgentCore Runtime role for the AcquireKit agent. No access to acquired "
            "accounts.",
            max_session_duration=Duration.hours(1),
            assumed_by=iam.ServicePrincipal(
                "bedrock-agentcore.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": self.account},
                    "ArnLike": {"aws:SourceArn": f"{arn_prefix}:*"},
                },
            ),
        )
        source_statements: list[iam.PolicyStatement]
        if image is not None:
            source_statements = [
                iam.PolicyStatement(
                    sid="PullImage",
                    actions=["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                    resources=[image.repository.repository_arn],
                ),
                iam.PolicyStatement(
                    sid="EcrAuthToken", actions=["ecr:GetAuthorizationToken"], resources=["*"]
                ),
            ]
        else:
            assert package is not None
            # One object, read only. The role cannot list the bootstrap bucket.
            source_statements = [
                iam.PolicyStatement(
                    sid="ReadCodePackage",
                    actions=["s3:GetObject"],
                    resources=[package.bucket.arn_for_objects(package.s3_object_key)],
                )
            ]
        for statement in (
            *source_statements,
            iam.PolicyStatement(
                sid="RuntimeLogGroups",
                actions=["logs:CreateLogGroup", "logs:DescribeLogStreams"],
                resources=[f"{log_groups}:/aws/bedrock-agentcore/runtimes/*"],
            ),
            iam.PolicyStatement(
                sid="RuntimeLogGroupSpanDelivery",
                actions=["logs:PutResourcePolicy"],
                resources=[f"{log_groups}:/aws/bedrock-agentcore/runtimes/{RUNTIME_NAME}-*"],
            ),
            iam.PolicyStatement(
                sid="DescribeLogGroups",
                actions=["logs:DescribeLogGroups"],
                resources=[f"{log_groups}:*"],
            ),
            iam.PolicyStatement(
                sid="RuntimeLogEvents",
                actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                resources=[f"{log_groups}:/aws/bedrock-agentcore/runtimes/*:log-stream:*"],
            ),
            iam.PolicyStatement(
                sid="Tracing",
                actions=[
                    "xray:PutTraceSegments",
                    "xray:PutTelemetryRecords",
                    "xray:GetSamplingRules",
                    "xray:GetSamplingTargets",
                ],
                resources=["*"],
            ),
            iam.PolicyStatement(
                sid="Metrics",
                actions=["cloudwatch:PutMetricData"],
                resources=["*"],
                conditions={"StringEquals": {"cloudwatch:namespace": "bedrock-agentcore"}},
            ),
            iam.PolicyStatement(
                sid="WorkloadAccessToken",
                actions=[
                    "bedrock-agentcore:GetWorkloadAccessToken",
                    "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
                    "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
                ],
                resources=[
                    f"{arn_prefix}:workload-identity-directory/default",
                    f"{arn_prefix}:workload-identity-directory/default/workload-identity/"
                    f"{RUNTIME_NAME}-*",
                ],
            ),
            invoke_model_statement(model_id, self.account),
            iam.PolicyStatement(
                sid="ApplyGuardrail",
                actions=["bedrock:ApplyGuardrail"],
                resources=[guardrail_arn],
            ),
            iam.PolicyStatement(
                sid="CallToolGateway",
                actions=["bedrock-agentcore:InvokeGateway"],
                resources=[self.gateway.attr_gateway_arn],
            ),
        ):
            self.runtime_role.add_to_policy(statement)
        # cdk-nag names an unresolved account as <AWS::AccountId>.
        nag_account = "<AWS::AccountId>" if Token.is_unresolved(self.account) else self.account
        nag_arn_prefix = f"arn:aws:bedrock-agentcore:{self.region}:{nag_account}"
        nag_log_groups = f"arn:aws:logs:{self.region}:{nag_account}:log-group"
        Validations.of(self.runtime_role).acknowledge(
            Acknowledgment(
                id="AwsSolutions-IAM5[Resource::*]",
                reason="Actions with no resource-level permissions (ecr:GetAuthorizationToken, "
                "X-Ray, CloudWatch PutMetricData limited by namespace).",
            ),
            *[
                Acknowledgment(
                    id=f"AwsSolutions-IAM5[Resource::{res}]",
                    reason="AgentCore creates the runtime log group and workload identity with "
                    "a generated suffix; the prefix is fixed to this runtime or service.",
                )
                for res in (
                    f"{nag_log_groups}:/aws/bedrock-agentcore/runtimes/*",
                    f"{nag_log_groups}:/aws/bedrock-agentcore/runtimes/{RUNTIME_NAME}-*",
                    f"{nag_log_groups}:/aws/bedrock-agentcore/runtimes/*:log-stream:*",
                    f"{nag_log_groups}:*",
                    f"{nag_arn_prefix}:workload-identity-directory/default/workload-identity/"
                    f"{RUNTIME_NAME}-*",
                    "arn:aws:bedrock:*::foundation-model/" + model_id + "*",
                    f"arn:aws:bedrock:*:{nag_account}:inference-profile/*{model_id}*",
                )
            ],
        )

        # ---- Runtime ---------------------------------------------------------------------
        environment = {
            "ACQUIREKIT_REGION": self.region,
            "ACQUIREKIT_GATEWAY_URL": self.gateway.attr_gateway_url,
            "ACQUIREKIT_GUARDRAIL_ID": guardrail_id,
            "ACQUIREKIT_GUARDRAIL_VERSION": guardrail_version,
        }
        authorizer = None
        if runtime_jwt_discovery_url:
            authorizer = agentcore.CfnRuntime.AuthorizerConfigurationProperty(
                custom_jwt_authorizer=agentcore.CfnRuntime.CustomJWTAuthorizerConfigurationProperty(
                    discovery_url=runtime_jwt_discovery_url,
                    allowed_clients=list(runtime_jwt_allowed_clients),
                )
            )
        artifact: agentcore.CfnRuntime.AgentRuntimeArtifactProperty
        if image is not None:
            artifact = agentcore.CfnRuntime.AgentRuntimeArtifactProperty(
                container_configuration=agentcore.CfnRuntime.ContainerConfigurationProperty(
                    container_uri=image.image_uri
                )
            )
        else:
            assert package is not None
            artifact = agentcore.CfnRuntime.AgentRuntimeArtifactProperty(
                code_configuration=agentcore.CfnRuntime.CodeConfigurationProperty(
                    code=agentcore.CfnRuntime.CodeProperty(
                        s3=agentcore.CfnRuntime.S3LocationProperty(
                            bucket=package.s3_bucket_name, prefix=package.s3_object_key
                        )
                    ),
                    runtime=agent_package.RUNTIME_ID,
                    entry_point=list(agent_package.ENTRY_POINT),
                )
            )
        self.runtime = agentcore.CfnRuntime(
            self,
            "Runtime",
            agent_runtime_name=RUNTIME_NAME,
            description="AcquireKit assessment agent (Strands on Claude, tools through the Gateway).",
            role_arn=self.runtime_role.role_arn,
            agent_runtime_artifact=artifact,
            network_configuration=agentcore.CfnRuntime.NetworkConfigurationProperty(
                network_mode="PUBLIC"
            ),
            protocol_configuration="HTTP",
            authorizer_configuration=authorizer,
            environment_variables=environment,
        )
        # The role's policy must exist before AgentCore reads the image or the code package.
        self.runtime.node.add_dependency(self.runtime_role)

        # ---- Alarms ----------------------------------------------------------------------
        # shortcut: dimensions follow the AgentCore Gateway metrics page (Resource = gateway
        # ARN); not proven against a live gateway. Re-check after the first deploy.
        alarm = cloudwatch.Alarm(
            self,
            "GatewaySystemErrorsAlarm",
            alarm_description="AgentCore Gateway server-side errors.",
            metric=cloudwatch.Metric(
                namespace="AWS/Bedrock-AgentCore",
                metric_name="SystemErrors",
                dimensions_map={"Resource": self.gateway.attr_gateway_arn},
                period=Duration.minutes(5),
                statistic="Sum",
            ),
            threshold=1,
            evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        )
        alarm.add_alarm_action(cw_actions.SnsAction(alarm_topic))

        Tags.of(self).add("Project", "AcquireKit")
        CfnOutput(self, "AgentRuntimeArn", value=self.runtime.attr_agent_runtime_arn)
        CfnOutput(self, "GatewayUrl", value=self.gateway.attr_gateway_url)
        CfnOutput(self, "GatewayArn", value=self.gateway.attr_gateway_arn)
        CfnOutput(self, "RuntimeRoleArn", value=self.runtime_role.role_arn)
