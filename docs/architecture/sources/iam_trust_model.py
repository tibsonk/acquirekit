"""IAM trust model: who trusts whom, and what the read-only role may do."""

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.compute import Lambda
from diagrams.aws.management import Cloudformation
from diagrams.aws.ml import Bedrock
from diagrams.aws.security import (
    IAMRole,
    IdentityAndAccessManagementIamAWSSts,
    IdentityAndAccessManagementIamPermissions,
)

from _common import ACQUIRED_CLUSTER, EDGE_ATTR, GRAPH_ATTR, NODE_ATTR, OUT_DIR, PARENT_CLUSTER

with Diagram(
    "AcquireKit: IAM trust model",
    filename=str(OUT_DIR / "iam-trust-model"),
    outformat=["png", "svg"],
    show=False,
    direction="LR",
    graph_attr=GRAPH_ATTR,
    node_attr=NODE_ATTR,
    edge_attr=EDGE_ATTR,
):
    with Cluster("Parent account", graph_attr=PARENT_CLUSTER):
        agentcore = Bedrock("bedrock-agentcore\n.amazonaws.com")
        runtime_role = IAMRole("AcquireKitAgentCore\nRuntimeRole\n(no AssumeRole)")
        gateway_role = IAMRole("AcquireKit\nGatewayRole\n(invoke 6 Lambdas)")
        lambda_svc = Lambda("lambda.amazonaws.com")
        disc_role = IAMRole("AcquireKit DiscoveryRole,\nTrackerRole and\nLandingZoneRole")
        operator_role = IAMRole("Operator role\n(CLI scans)")
        sts = IdentityAndAccessManagementIamAWSSts("AWS STS\n(session <= 1 h)")
    with Cluster("Acquired account", graph_attr=ACQUIRED_CLUSTER):
        stack = Cloudformation("Customer-deployed\nstack")
        ro_role = IAMRole("AcquireKitReadOnlyRole\n(ExternalId required)")
        allow = IdentityAndAccessManagementIamPermissions("SecurityAudit +\nViewOnlyAccess")
        deny = IdentityAndAccessManagementIamPermissions("Inline Deny:\nwrites and secret reads")
    agentcore >> Edge(label="trusted by") >> runtime_role
    agentcore >> Edge(label="trusted by") >> gateway_role
    lambda_svc >> Edge(label="trusted by") >> disc_role
    disc_role >> Edge(label="AssumeRole") >> sts
    operator_role >> Edge(label="AssumeRole\n(TrustedRoleArns)") >> sts
    sts >> Edge(label="  + ExternalId", color="#D13212", penwidth="2") >> ro_role
    stack >> Edge(label="creates") >> ro_role
    ro_role >> Edge(label="allows", tailport="s") >> allow
    ro_role >> Edge(label="denies", color="#D13212", tailport="e") >> deny
