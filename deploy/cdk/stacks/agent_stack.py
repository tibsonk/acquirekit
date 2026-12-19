"""Bedrock agent plus Lambda-backed action group tools.

The ``bedrock.CfnAgent`` resource is kept as it was; a later change ports the
agent to Amazon Bedrock AgentCore (Runtime + Gateway) and the Lambdas become
Gateway targets. Everything else here is meant to carry over:

* one IAM role per Lambda (created in ``IamStack``),
* per-function log group with retention, X-Ray tracing, an SQS DLQ,
  reserved concurrency, arm64, and error/duration alarms,
* least-privilege access to the outputs bucket (``StorageStack``),
* a standalone Bedrock Guardrail with a prompt-attack filter, used by
  ``invoke_model`` in the security and merge-plan tools.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import jsii
from aws_cdk import (
    Acknowledgment,
    AssetHashType,
    BundlingOptions,
    CfnOutput,
    Duration,
    ILocalBundling,
    RemovalPolicy,
    Stack,
    Tags,
    Validations,
)
from aws_cdk import aws_bedrock as bedrock
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_sqs as sqs
from constructs import Construct

REPO_ROOT = Path(__file__).resolve().parents[3]
AGENT_CONFIG = REPO_ROOT / "src" / "agent" / "agent_config.json"
SYSTEM_PROMPT = REPO_ROOT / "src" / "agent" / "prompts" / "system_prompt.txt"
# Optional prebuilt layer directory (must contain python/). Unset: CDK bundles it.
LAYER_DIR_ENV = "ACQUIREKIT_LAYER_DIR"

RUNTIME = lambda_.Runtime.PYTHON_3_15
ARCHITECTURE = lambda_.Architecture.ARM_64
# Linux wheels for the runtime and architecture above.
_PIP_PLATFORM = "manylinux2014_aarch64"
_PIP_PYTHON = "3.15"
LAYER_REQUIREMENTS = [
    "boto3>=1.34.0",
    "botocore>=1.34.0",
    "pydantic>=2.0",
    "rich>=13.0",
    "jinja2>=3.1",
    "networkx>=3.0",
]

DEFAULT_LOG_RETENTION = logs.RetentionDays.THREE_MONTHS
DEFAULT_RESERVED_CONCURRENCY = 5

# action group name -> (lambda function name, handler module, timeout s, memory MB)
TOOLS: dict[str, tuple[str, str, int, int]] = {
    "DiscoveryTools": ("acquirekit-discovery", "discovery", 900, 2048),
    "SecurityAssessment": ("acquirekit-security", "security", 300, 512),
    "ConflictDetection": ("acquirekit-conflicts", "conflicts", 300, 512),
    "MergePlan": ("acquirekit-merge-plan", "merge_plan", 600, 512),
    "IntegrationTracker": ("acquirekit-tracker", "tracker", 300, 512),
}

# module -> (S3 key prefixes it reads, prefix it writes). Keys are
# "<module>/<anything>". Nothing gets s3:DeleteObject.
S3_ACCESS: dict[str, tuple[tuple[str, ...], str]] = {
    "discovery": ((), "discovery"),
    "security": (("discovery",), "security"),
    "conflicts": (("discovery",), "conflicts"),
    "merge_plan": (("discovery", "security", "conflicts"), "merge_plan"),
    "tracker": (("merge_plan", "tracker"), "tracker"),
}
BEDROCK_MODULES = ("security", "merge_plan")
# Keep in step with iam_stack.py (a test compares them).
ASSUME_ROLE_MODULES = ("discovery", "tracker")
EXTERNAL_ID_SECRET_PREFIX = "acquirekit/external-id/"

_CODE_EXCLUDES = [
    "/.git",
    "/.venv",
    "/deploy",
    "/docs",
    "/tests",
    "/outputs",
    "/demo-output",
    "/examples",
    "/Project_Docs",
    "/build",
    "/dist",
    "/site",
    "/scripts",
    "cdk.out",
    "**/__pycache__",
    "*.egg-info",
    ".*",
]


@jsii.implements(ILocalBundling)
class _PipLocalBundling:
    """Build the dependency layer with the host's pip (Linux wheels only)."""

    def try_bundle(self, output_dir: str, *, image: Any = None, **_: Any) -> bool:  # noqa: ARG002
        cmd = [
            sys.executable, "-m", "pip", "install", "--quiet",
            "--target", str(Path(output_dir) / "python"),
            "--platform", _PIP_PLATFORM, "--implementation", "cp",
            "--python-version", _PIP_PYTHON, "--only-binary=:all:",
            *LAYER_REQUIREMENTS,
        ]  # fmt: skip
        try:
            subprocess.run(cmd, check=True)  # noqa: S603 - fixed argument list
        except (OSError, subprocess.CalledProcessError):
            return False  # fall back to Docker bundling
        return True


def _layer_code() -> lambda_.Code:
    prebuilt = os.environ.get(LAYER_DIR_ENV)
    if prebuilt:
        return lambda_.Code.from_asset(prebuilt)
    pip = "pip install --quiet --target /asset-output/python " + " ".join(
        f"'{r}'" for r in LAYER_REQUIREMENTS
    )
    # The asset hash is the requirement list, not the (empty) source dir.
    return lambda_.Code.from_asset(
        str(Path(__file__).parent),
        asset_hash=json.dumps(LAYER_REQUIREMENTS + [_PIP_PLATFORM, _PIP_PYTHON]),
        asset_hash_type=AssetHashType.CUSTOM,
        bundling=BundlingOptions(
            image=RUNTIME.bundling_image,
            platform="linux/arm64",
            command=["bash", "-c", pip],
            local=_PipLocalBundling(),
        ),
    )


class AgentStack(Stack):
    """Lambda tools, a dependency layer, a guardrail, and the Bedrock agent."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        agent_role: iam.IRole,
        function_roles: dict[str, iam.IRole],
        output_bucket: s3.IBucket,
        output_key: kms.IKey,
        log_retention: logs.RetentionDays = DEFAULT_LOG_RETENTION,
        reserved_concurrency: int = DEFAULT_RESERVED_CONCURRENCY,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        config = json.loads(AGENT_CONFIG.read_text(encoding="utf-8"))

        self.guardrail = bedrock.CfnGuardrail(
            self,
            "Guardrail",
            name="acquirekit-prompt-attack",
            description="Blocks prompt attacks carried in inventory text (tags, names).",
            blocked_input_messaging="AcquireKit blocked this input: possible prompt attack.",
            blocked_outputs_messaging="AcquireKit blocked this model output.",
            content_policy_config=bedrock.CfnGuardrail.ContentPolicyConfigProperty(
                filters_config=[
                    bedrock.CfnGuardrail.ContentFilterConfigProperty(
                        type="PROMPT_ATTACK", input_strength="HIGH", output_strength="NONE"
                    )
                ]
            ),
        )
        self.guardrail_version = bedrock.CfnGuardrailVersion(
            self,
            "GuardrailVersion",
            guardrail_identifier=self.guardrail.attr_guardrail_id,
            description="Initial version",
        )

        layer = lambda_.LayerVersion(
            self,
            "DependenciesLayer",
            code=_layer_code(),
            compatible_runtimes=[RUNTIME],
            compatible_architectures=[ARCHITECTURE],
            description="AcquireKit Python dependencies",
        )
        code = lambda_.Code.from_asset(str(REPO_ROOT), exclude=_CODE_EXCLUDES)

        self.dlq = sqs.Queue(
            self,
            "ToolsDlq",
            encryption=sqs.QueueEncryption.SQS_MANAGED,
            enforce_ssl=True,
            retention_period=Duration.days(14),
        )
        Validations.of(self.dlq).acknowledge(
            Acknowledgment(id="AwsSolutions-SQS3", reason="This queue is the Lambda DLQ.")
        )

        functions: dict[str, lambda_.Function] = {}
        for group, (fn_name, module, timeout, memory) in TOOLS.items():
            name = module.title().replace("_", "")
            # Import the role (mutable) so grants CDK adds here (X-Ray, DLQ)
            # become a policy in this stack, not a cycle back to IamStack.
            role = iam.Role.from_role_arn(
                self, f"{name}Role", function_roles[module].role_arn, mutable=True
            )
            Validations.of(role).acknowledge(
                Acknowledgment(
                    id="AwsSolutions-IAM5[Resource::*]",
                    reason="Added by CDK for X-Ray tracing: xray:PutTraceSegments and "
                    "xray:PutTelemetryRecords have no resource-level permissions.",
                )
            )
            log_group = logs.LogGroup(
                self,
                f"{name}Logs",
                retention=log_retention,
                removal_policy=RemovalPolicy.RETAIN,
            )
            environment = {
                "ACQUIREKIT_REGION": self.region,
                "ACQUIREKIT_OUTPUT_BUCKET": output_bucket.bucket_name,
                "ACQUIREKIT_OUTPUT_PREFIX": S3_ACCESS[module][1] + "/",
            }
            if module in ASSUME_ROLE_MODULES:
                environment["ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX"] = EXTERNAL_ID_SECRET_PREFIX
            if module in BEDROCK_MODULES:
                environment["ACQUIREKIT_GUARDRAIL_ID"] = self.guardrail.attr_guardrail_id
                environment["ACQUIREKIT_GUARDRAIL_VERSION"] = self.guardrail_version.attr_version
            fn = lambda_.Function(
                self,
                f"{name}Fn",
                function_name=fn_name,
                runtime=RUNTIME,
                architecture=ARCHITECTURE,
                handler=f"src.agent.tools.{module}.lambda_handler",
                code=code,
                layers=[layer],
                role=role,
                timeout=Duration.seconds(timeout),
                memory_size=memory,
                environment=environment,
                log_group=log_group,
                tracing=lambda_.Tracing.ACTIVE,
                dead_letter_queue=self.dlq,
                reserved_concurrent_executions=reserved_concurrency or None,
            )
            fn.add_permission(
                f"Invoke{module}",
                principal=iam.ServicePrincipal("bedrock.amazonaws.com"),
                action="lambda:InvokeFunction",
                source_account=self.account,
            )
            self._grant_outputs(name, module, role, output_bucket, output_key)
            if module in BEDROCK_MODULES:
                iam.Policy(
                    self,
                    f"{name}GuardrailPolicy",
                    roles=[role],
                    statements=[
                        iam.PolicyStatement(
                            sid="ApplyAcquireKitGuardrail",
                            actions=["bedrock:ApplyGuardrail"],
                            resources=[self.guardrail.attr_guardrail_arn],
                        )
                    ],
                )
            self._alarms(name, fn, timeout)
            functions[group] = fn

        # Unchanged: the AgentCore port replaces this resource.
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

        Validations.of(self.agent).acknowledge(
            Acknowledgment(
                id="CloudFormation-Validate::W3697",
                reason="Bedrock Agents is kept until the planned port to Bedrock AgentCore.",
            )
        )

        Tags.of(self).add("Project", "AcquireKit")
        CfnOutput(self, "AgentId", value=self.agent.attr_agent_id)
        CfnOutput(self, "GuardrailIdOutput", value=self.guardrail.attr_guardrail_id)
        CfnOutput(self, "GuardrailVersionNumber", value=self.guardrail_version.attr_version)
        CfnOutput(self, "DlqUrl", value=self.dlq.queue_url)

    def _grant_outputs(
        self,
        name: str,
        module: str,
        role: iam.IRole,
        bucket: s3.IBucket,
        key: kms.IKey,
    ) -> None:
        """Read the listed prefixes, write the module's own prefix. No delete."""
        reads, write = S3_ACCESS[module]
        via_s3 = {"StringEquals": {"kms:ViaService": f"s3.{self.region}.amazonaws.com"}}
        statements = [
            iam.PolicyStatement(
                sid="WriteOwnPrefix",
                actions=["s3:PutObject"],
                resources=[bucket.arn_for_objects(f"{write}/*")],
            ),
            iam.PolicyStatement(
                sid="EncryptViaS3",
                # Decrypt is needed for multipart uploads with SSE-KMS.
                actions=["kms:GenerateDataKey", "kms:Decrypt"],
                resources=[key.key_arn],
                conditions=via_s3,
            ),
        ]
        if reads:
            statements.append(
                iam.PolicyStatement(
                    sid="ReadInputPrefixes",
                    actions=["s3:GetObject"],
                    resources=[bucket.arn_for_objects(f"{p}/*") for p in reads],
                )
            )
            statements.append(
                iam.PolicyStatement(
                    sid="ListInputPrefixes",
                    actions=["s3:ListBucket"],
                    resources=[bucket.bucket_arn],
                    conditions={"StringLike": {"s3:prefix": [f"{p}/*" for p in reads]}},
                )
            )
        policy = iam.Policy(self, f"{name}OutputsPolicy", roles=[role], statements=statements)
        Validations.of(policy).acknowledge(
            Acknowledgment(
                id="AwsSolutions-IAM5",
                reason="Object ARNs are scoped to this module's key prefixes in the outputs "
                "bucket; object names are not known at deploy time.",
            )
        )

    def _alarms(self, name: str, fn: lambda_.Function, timeout: int) -> None:
        """Alarm on any error, and on p99 duration above 80% of the timeout."""
        cloudwatch.Alarm(
            self,
            f"{name}ErrorsAlarm",
            alarm_description=f"{fn.function_name} returned errors.",
            metric=fn.metric_errors(period=Duration.minutes(5), statistic="Sum"),
            threshold=1,
            evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        )
        cloudwatch.Alarm(
            self,
            f"{name}DurationAlarm",
            alarm_description=f"{fn.function_name} p99 duration is near its timeout.",
            metric=fn.metric_duration(period=Duration.minutes(5), statistic="p99"),
            threshold=timeout * 1000 * 0.8,
            evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        )
