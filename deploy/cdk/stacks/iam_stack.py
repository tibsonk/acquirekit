"""Parent-account IAM: one role per Lambda tool, the Gateway role, the parent reader.

Least privilege (Well-Architected SEC03):

* Each Lambda tool has its own role. Only ``discovery``, ``tracker`` and
  ``landing_zone`` may call ``sts:AssumeRole``, and only on ``AcquireKitReadOnlyRole`` in the
  accounts listed in the ``acquired_account_ids`` CDK context value.
* Only ``security`` and ``merge_plan`` may invoke Bedrock, and only the one
  Claude Sonnet model.
* ``landing_zone`` also reads the parent organization with list/get calls on
  Organizations and Control Tower (no write action, no resource-level scoping exists).
* ``conflicts`` makes no AWS calls, so its role has logging only.

The AgentCore Gateway role may invoke only the six tool functions. The AgentCore
Runtime role is created next to the Runtime (``agentcore_stack.py``) because it
needs the image repository and the Gateway ARN.

S3 output and guardrail permissions are added by the agent stack, which owns
those resources, as separate ``AWS::IAM::Policy`` resources (no stack cycle).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from aws_cdk import Acknowledgment, CfnOutput, Duration, Stack, Tags, Token, Validations
from aws_cdk import aws_iam as iam
from constructs import Construct

GATEWAY_ROLE_NAME = "AcquireKitGatewayRole"
# Gateway names get a generated suffix: the gateway ARN is gateway/<name>-<10 chars>.
GATEWAY_NAME = "acquirekit-gateway"
PARENT_READER_ROLE_NAME = "AcquireKitParentReaderRole"
READ_ONLY_ROLE_NAME = "AcquireKitReadOnlyRole"
DEFAULT_MODEL_ID = "anthropic.claude-sonnet-4-6"
# Secrets Manager name prefix for per-account ExternalIds (B-06). The Lambdas read
# <prefix><account_alias>; see acquirekit/agent/external_id.py.
EXTERNAL_ID_SECRET_PREFIX = "acquirekit/external-id/"

# Lambda tool module -> IAM role name. Discovery and tracker names are
# fixed because the customer template (acquirekit/iam/acquired_role.yaml) trusts them.
FUNCTION_ROLE_NAMES: dict[str, str] = {
    "discovery": "AcquireKitDiscoveryRole",
    "security": "AcquireKitSecurityRole",
    "conflicts": "AcquireKitConflictsRole",
    "landing_zone": "AcquireKitLandingZoneRole",
    "merge_plan": "AcquireKitMergePlanRole",
    "tracker": "AcquireKitTrackerRole",
}
# Lambda function name per tool module (the Gateway targets). Keep in step with
# acquirekit/agent/tool_schemas.py (a test compares them).
FUNCTION_NAMES: dict[str, str] = {
    "discovery": "acquirekit-discovery",
    "security": "acquirekit-security",
    "conflicts": "acquirekit-conflicts",
    "landing_zone": "acquirekit-landing-zone",
    "merge_plan": "acquirekit-merge-plan",
    "tracker": "acquirekit-tracker",
}
ASSUME_ROLE_MODULES = ("discovery", "tracker", "landing_zone")
BEDROCK_MODULES = ("security", "merge_plan")

_ACCOUNT_ID = re.compile(r"^\d{12}$")
_ORG_ID = re.compile(r"^o-[a-z0-9]{10,32}$")

# Keep in step with acquirekit/iam/parent_role.json.
_PARENT_READ_ACTIONS = [
    "sts:GetCallerIdentity",
    "ec2:Describe*",
    "ec2:Get*",
    "rds:Describe*",
    "rds:List*",
    "s3:Get*",
    "s3:List*",
    "iam:Get*",
    "iam:List*",
    "lambda:Get*",
    "lambda:List*",
    "ecs:Describe*",
    "ecs:List*",
    "eks:Describe*",
    "eks:List*",
    "cloudformation:Describe*",
    "cloudformation:Get*",
    "cloudformation:List*",
    "config:Describe*",
    "config:Get*",
    "config:List*",
    "organizations:Describe*",
    "organizations:List*",
    "tag:Get*",
]

# Keep in step with DenySensitiveDataReads in acquirekit/iam/*.json and acquired_role.yaml.
# lambda:GetFunctionConfiguration is NOT here: the discovery collectors call it for
# VPC-attached functions (LambdaCollector). The collector redacts environment
# variable values, so they never reach the inventory.
SENSITIVE_DATA_READS = [
    "s3:GetObject*",
    "ec2:GetPasswordData",
    "ec2:GetConsoleOutput",
    "ec2:GetConsoleScreenshot",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter*",
    "kms:Decrypt",
    "lambda:GetFunction",
    "ecs:DescribeTaskDefinition",
    "cloudformation:GetTemplate",
    "codebuild:BatchGetProjects",
    "states:DescribeStateMachine",
]


# The only parent-organization calls the landing-zone Lambda makes. All read-only.
LANDING_ZONE_READ_ACTIONS = [
    "organizations:DescribeOrganization",
    "organizations:ListRoots",
    "organizations:ListOrganizationalUnitsForParent",
    "organizations:ListAccountsForParent",
    "organizations:ListPolicies",
    "organizations:DescribePolicy",
    "organizations:ListTargetsForPolicy",
    "organizations:ListAWSServiceAccessForOrganization",
    "organizations:ListDelegatedAdministrators",
    "organizations:ListDelegatedServicesForAccount",
    "controltower:ListLandingZones",
    "controltower:GetLandingZone",
    "controltower:ListEnabledControls",
    "controltower:ListEnabledBaselines",
]


def invoke_model_statement(model_id: str, account: str) -> iam.PolicyStatement:
    """Invoke one Claude model, directly or through an inference profile."""
    return iam.PolicyStatement(
        sid="InvokeSonnetOnly",
        actions=["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
        resources=[
            f"arn:aws:bedrock:*::foundation-model/{model_id}*",
            f"arn:aws:bedrock:*:{account}:inference-profile/*{model_id}*",
        ],
    )


def parse_account_ids(value: str | Sequence[str] | None) -> list[str]:
    """Return the validated 12-digit account IDs from a list or comma string."""
    if value is None:
        return []
    items = value.split(",") if isinstance(value, str) else list(value)
    ids = [str(i).strip() for i in items if str(i).strip()]
    bad = [i for i in ids if not _ACCOUNT_ID.match(i)]
    if bad:
        raise ValueError(f"acquired_account_ids has invalid account IDs: {bad}")
    return sorted(set(ids))


class IamStack(Stack):
    """Parent-account roles: per-Lambda roles, AgentCore Gateway role, parent reader."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        acquired_account_ids: Sequence[str],
        acquired_org_id: str | None = None,
        model_id: str = DEFAULT_MODEL_ID,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        accounts = parse_account_ids(acquired_account_ids)
        if not accounts:
            # Fail closed: no allow-list means no cross-account access (B-05).
            raise ValueError(
                "Set CDK context acquired_account_ids (comma-separated 12-digit IDs), "
                "e.g. cdk synth -c acquired_account_ids=111111111111,222222222222"
            )
        if acquired_org_id and not _ORG_ID.match(acquired_org_id):
            raise ValueError(f"acquired_org_id is not an Organizations ID: {acquired_org_id}")

        invoke_model = invoke_model_statement(model_id, self.account)

        # cdk-nag names an unresolved account as <AWS::AccountId>.
        account = "<AWS::AccountId>" if Token.is_unresolved(self.account) else self.account
        bedrock_acks = [
            Acknowledgment(
                id=f"AwsSolutions-IAM5[Resource::{arn}]",
                reason="One model only. The wildcards cover the model version suffix and "
                "the regions a cross-region inference profile routes to.",
            )
            for arn in (
                f"arn:aws:bedrock:*::foundation-model/{model_id}*",
                f"arn:aws:bedrock:*:{account}:inference-profile/*{model_id}*",
            )
        ]
        lambda_basic = Acknowledgment(
            id="AwsSolutions-IAM4[Policy::arn:<AWS::Partition>:iam::aws:policy/"
            "service-role/AWSLambdaBasicExecutionRole]",
            reason="AWS-maintained policy that only allows writing to CloudWatch Logs.",
        )

        self.function_roles: dict[str, iam.Role] = {}
        for module, role_name in FUNCTION_ROLE_NAMES.items():
            role = iam.Role(
                self,
                f"{module.title().replace('_', '')}Role",
                role_name=role_name,
                description=f"Execution role for the AcquireKit {module} Lambda tool.",
                max_session_duration=Duration.hours(1),
                assumed_by=iam.ServicePrincipal(
                    "lambda.amazonaws.com",
                    conditions={"StringEquals": {"aws:SourceAccount": self.account}},
                ),
                managed_policies=[
                    iam.ManagedPolicy.from_aws_managed_policy_name(
                        "service-role/AWSLambdaBasicExecutionRole"
                    )
                ],
            )
            Validations.of(role).acknowledge(lambda_basic)
            self.function_roles[module] = role

        conditions: dict[str, Any] = {}
        if acquired_org_id:
            conditions = {"StringEquals": {"aws:ResourceOrgID": acquired_org_id}}
        acquired_arns = [f"arn:aws:iam::{a}:role/{READ_ONLY_ROLE_NAME}" for a in accounts]
        for module in ASSUME_ROLE_MODULES:
            self.function_roles[module].add_to_policy(
                iam.PolicyStatement(
                    sid="AssumeAcquiredReadOnlyRoles",
                    actions=["sts:AssumeRole"],
                    resources=acquired_arns,
                    conditions=conditions or None,
                )
            )
        secret_arn = f"arn:aws:secretsmanager:*:{self.account}:secret:{EXTERNAL_ID_SECRET_PREFIX}*"
        for module in ASSUME_ROLE_MODULES:
            self.function_roles[module].add_to_policy(
                iam.PolicyStatement(
                    sid="ReadExternalIdSecrets",
                    actions=["secretsmanager:GetSecretValue"],
                    resources=[secret_arn],
                )
            )
            Validations.of(self.function_roles[module]).acknowledge(
                Acknowledgment(
                    id=f"AwsSolutions-IAM5[Resource::arn:aws:secretsmanager:*:{account}:secret:"
                    f"{EXTERNAL_ID_SECRET_PREFIX}*]",
                    reason="One secret per acquired account under a fixed name prefix; "
                    "Secrets Manager appends a random suffix to every secret ARN.",
                )
            )
        self.function_roles["discovery"].add_to_policy(
            iam.PolicyStatement(
                sid="AssumeParentReaderRole",
                actions=["sts:AssumeRole"],
                resources=[f"arn:aws:iam::{self.account}:role/{PARENT_READER_ROLE_NAME}"],
            )
        )
        self.function_roles["landing_zone"].add_to_policy(
            iam.PolicyStatement(
                sid="ReadParentOrganization",
                actions=LANDING_ZONE_READ_ACTIONS,
                resources=["*"],
            )
        )
        Validations.of(self.function_roles["landing_zone"]).acknowledge(
            Acknowledgment(
                id="AwsSolutions-IAM5[Resource::*]",
                reason="Organizations and Control Tower list/get calls on the organization "
                "have no resource-level permissions. The actions are read-only.",
            )
        )
        for module in BEDROCK_MODULES:
            self.function_roles[module].add_to_policy(invoke_model)
            Validations.of(self.function_roles[module]).acknowledge(*bedrock_acks)

        self.parent_reader_role = iam.Role(
            self,
            "ParentReaderRole",
            role_name=PARENT_READER_ROLE_NAME,
            description="Read-only role used to read the parent baseline.",
            max_session_duration=Duration.hours(1),
            assumed_by=iam.ArnPrincipal(self.function_roles["discovery"].role_arn),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("SecurityAudit"),
                iam.ManagedPolicy.from_aws_managed_policy_name("job-function/ViewOnlyAccess"),
            ],
        )
        Validations.of(self.parent_reader_role).acknowledge(
            *[
                Acknowledgment(
                    id=f"AwsSolutions-IAM4[Policy::arn:<AWS::Partition>:iam::aws:policy/{name}]",
                    reason="AWS-maintained read-only policy, capped by the explicit "
                    "DenyAllExceptReadOnly and DenySensitiveDataReads statements.",
                )
                for name in ("SecurityAudit", "job-function/ViewOnlyAccess")
            ]
        )
        self.parent_reader_role.add_to_policy(
            iam.PolicyStatement(
                sid="DenyAllExceptReadOnly",
                effect=iam.Effect.DENY,
                not_actions=_PARENT_READ_ACTIONS,
                resources=["*"],
            )
        )
        self.parent_reader_role.add_to_policy(
            iam.PolicyStatement(
                sid="DenySensitiveDataReads",
                effect=iam.Effect.DENY,
                actions=SENSITIVE_DATA_READS,
                resources=["*"],
            )
        )

        # AgentCore Gateway service role. It invokes the five tool functions and nothing else.
        # The trust names the gateway by its name prefix because the ARN is not known yet.
        self.gateway_role = iam.Role(
            self,
            "GatewayRole",
            role_name=GATEWAY_ROLE_NAME,
            description="AgentCore Gateway service role for AcquireKit. Invokes the tool Lambdas.",
            max_session_duration=Duration.hours(1),
            assumed_by=iam.ServicePrincipal(
                "bedrock-agentcore.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": self.account},
                    "ArnLike": {
                        "aws:SourceArn": f"arn:aws:bedrock-agentcore:{self.region}:{self.account}"
                        f":gateway/{GATEWAY_NAME}-*"
                    },
                },
            ),
        )
        function_arns = [
            f"arn:aws:lambda:{self.region}:{self.account}:function:{name}"
            for name in FUNCTION_NAMES.values()
        ]
        self.gateway_role.add_to_policy(
            iam.PolicyStatement(
                sid="InvokeToolFunctions",
                actions=["lambda:InvokeFunction"],
                resources=function_arns,
            )
        )

        Tags.of(self).add("Project", "AcquireKit")
        CfnOutput(self, "GatewayRoleArn", value=self.gateway_role.role_arn)
        CfnOutput(self, "DiscoveryRoleArn", value=self.function_roles["discovery"].role_arn)
        CfnOutput(self, "TrackerRoleArn", value=self.function_roles["tracker"].role_arn)
        CfnOutput(self, "LandingZoneRoleArn", value=self.function_roles["landing_zone"].role_arn)
        CfnOutput(self, "ParentReaderRoleArn", value=self.parent_reader_role.role_arn)
