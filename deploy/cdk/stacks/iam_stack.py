"""Parent-account IAM: agent execution role and parent baseline reader role."""

from __future__ import annotations

from typing import Any

from aws_cdk import CfnOutput, Duration, Stack, Tags
from aws_cdk import aws_iam as iam
from constructs import Construct

AGENT_ROLE_NAME = "AcquireKitAgentExecutionRole"
PARENT_READER_ROLE_NAME = "AcquireKitParentReaderRole"
READ_ONLY_ROLE_NAME = "AcquireKitReadOnlyRole"
DEFAULT_MODEL_ID = "anthropic.claude-sonnet-4-20250514"

# Keep in step with src/iam/parent_role.json.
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


class IamStack(Stack):
    """Creates the two parent-account roles. Same shape as src/iam/*.json."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        model_id: str = DEFAULT_MODEL_ID,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        self.agent_role = iam.Role(
            self,
            "AgentExecutionRole",
            role_name=AGENT_ROLE_NAME,
            description="Execution role for the AcquireKit agent and its Lambda tools.",
            max_session_duration=Duration.hours(1),
            assumed_by=iam.CompositePrincipal(
                iam.ServicePrincipal(
                    "bedrock.amazonaws.com",
                    conditions={"StringEquals": {"aws:SourceAccount": self.account}},
                ),
                iam.ServicePrincipal("lambda.amazonaws.com"),
            ),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSLambdaBasicExecutionRole"
                )
            ],
        )
        self.agent_role.add_to_policy(
            iam.PolicyStatement(
                sid="AssumeReadOnlyRoles",
                actions=["sts:AssumeRole"],
                resources=[
                    f"arn:aws:iam::*:role/{READ_ONLY_ROLE_NAME}",
                    f"arn:aws:iam::{self.account}:role/{PARENT_READER_ROLE_NAME}",
                ],
            )
        )
        self.agent_role.add_to_policy(
            iam.PolicyStatement(
                sid="InvokeSonnetOnly",
                actions=["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                resources=[
                    f"arn:aws:bedrock:*::foundation-model/{model_id}*",
                    f"arn:aws:bedrock:*:{self.account}:inference-profile/*{model_id}*",
                ],
            )
        )

        self.parent_reader_role = iam.Role(
            self,
            "ParentReaderRole",
            role_name=PARENT_READER_ROLE_NAME,
            description="Read-only role used to read the parent baseline.",
            max_session_duration=Duration.hours(1),
            assumed_by=iam.ArnPrincipal(self.agent_role.role_arn),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("SecurityAudit"),
                iam.ManagedPolicy.from_aws_managed_policy_name("job-function/ViewOnlyAccess"),
            ],
        )
        self.parent_reader_role.add_to_policy(
            iam.PolicyStatement(
                sid="DenyAllExceptReadOnly",
                effect=iam.Effect.DENY,
                not_actions=_PARENT_READ_ACTIONS,
                resources=["*"],
            )
        )

        Tags.of(self).add("Project", "AcquireKit")
        CfnOutput(self, "AgentRoleArn", value=self.agent_role.role_arn)
        CfnOutput(self, "ParentReaderRoleArn", value=self.parent_reader_role.role_arn)
