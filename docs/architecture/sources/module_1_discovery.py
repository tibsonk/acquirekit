"""Module 1 detail: entry points, role assumption, and collectors."""

from diagrams import Cluster, Diagram
from diagrams.aws.compute import EC2, ECS, EKS, Lambda
from diagrams.aws.cost import CostExplorer
from diagrams.aws.database import RDS
from diagrams.aws.general import User
from diagrams.aws.management import Cloudformation, Config
from diagrams.aws.ml import Bedrock
from diagrams.aws.network import VPC
from diagrams.aws.security import IAM, IAMRole, IdentityAndAccessManagementIamAWSSts
from diagrams.aws.storage import S3

from _common import ACQUIRED_CLUSTER, EDGE_ATTR, edge, GRAPH_ATTR, NODE_ATTR, OUT_DIR, PARENT_CLUSTER

with Diagram(
    "AcquireKit: Module 1 discovery",
    filename=str(OUT_DIR / "module-1-discovery"),
    outformat=["png", "svg"],
    show=False,
    direction="LR",
    graph_attr=GRAPH_ATTR,
    node_attr=NODE_ATTR,
    edge_attr=EDGE_ATTR,
):
    cli_user = User("Operator\n(CLI)")
    with Cluster("Parent account", graph_attr=PARENT_CLUSTER):
        agent = Bedrock("AgentCore\nGateway")
        scanner = Lambda("Discovery scanner\n(Lambda or CLI)")
        sts = IdentityAndAccessManagementIamAWSSts("AWS STS")
    with Cluster("Acquired account", graph_attr=ACQUIRED_CLUSTER):
        role = IAMRole("AcquireKit\nReadOnlyRole")
        with Cluster("Per-region collectors", graph_attr={"labeljust": "l"}):
            regional = [
                EC2("EC2"),
                VPC("VPC"),
                RDS("RDS"),
                Lambda("Lambda"),
                ECS("ECS"),
                EKS("EKS"),
                Cloudformation("CloudFormation"),
            ]
        with Cluster("Global collectors"):
            glob = [S3("S3"), IAM("IAM"), Config("Config"), CostExplorer("Cost Explorer")]
    cli_user >> edge("run scan") >> scanner
    agent >> edge("tool call") >> scanner
    scanner >> edge("get session") >> sts
    sts >> edge("AssumeRole + ExternalId", color="#D13212", penwidth="2") >> role
    for n in regional + glob:
        role >> edge(style="dashed", color="#147EBA") >> n
