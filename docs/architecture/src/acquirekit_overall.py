"""Overall system: parent account services and the cross-account read path."""

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.compute import EC2, ECS, Lambda
from diagrams.aws.database import RDS
from diagrams.aws.general import User
from diagrams.aws.ml import Bedrock
from diagrams.aws.security import IAMRole, IdentityAndAccessManagementIamAWSSts
from diagrams.aws.storage import S3

from _common import ACQUIRED_CLUSTER, EDGE_ATTR, GRAPH_ATTR, NODE_ATTR, OUT_DIR, PARENT_CLUSTER

with Diagram(
    "AcquireKit: overall system",
    filename=str(OUT_DIR / "acquirekit-overall"),
    outformat=["png", "svg"],
    show=False,
    direction="LR",
    graph_attr=GRAPH_ATTR,
    node_attr=NODE_ATTR,
    edge_attr=EDGE_ATTR,
):
    operator = User("Operator")
    with Cluster("Parent account", graph_attr=PARENT_CLUSTER):
        runtime = Bedrock("AgentCore Runtime\n(agent container)")
        gateway = Bedrock("AgentCore Gateway\n(IAM auth)")
        with Cluster("Lambda tools (Gateway targets)"):
            tools = [
                Lambda("discovery"),
                Lambda("security"),
                Lambda("conflicts"),
                Lambda("merge-plan"),
                Lambda("tracker"),
            ]
        disc_role = IAMRole("AcquireKit\nDiscoveryRole")
        sts = IdentityAndAccessManagementIamAWSSts("AWS STS")
        model = Bedrock("Claude Sonnet")
    with Cluster("Acquired account", graph_attr=ACQUIRED_CLUSTER):
        ro_role = IAMRole("AcquireKit\nReadOnlyRole")
        svc = [EC2("EC2 / VPC"), S3("S3"), RDS("RDS"), ECS("ECS / EKS")]
    operator >> Edge(label="invoke") >> runtime
    runtime >> Edge(label="InvokeModel") >> model
    runtime >> Edge(label="SigV4") >> gateway
    for t in tools:
        gateway >> t
    tools[3] >> Edge(label="InvokeModel") >> model
    tools[0] >> disc_role >> sts
    sts >> Edge(label="AssumeRole + ExternalId", color="#D13212", penwidth="2") >> ro_role
    for s in svc:
        ro_role >> Edge(style="dashed", color="#147EBA") >> s
