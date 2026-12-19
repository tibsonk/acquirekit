"""AWS services AcquireKit calls, grouped by module (read-only APIs)."""

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.compute import EC2, ECS, EKS, Lambda
from diagrams.aws.cost import CostExplorer
from diagrams.aws.database import RDS
from diagrams.aws.management import (
    Cloudformation,
    Cloudtrail,
    Config,
    ControlTower,
    Organizations,
)
from diagrams.aws.ml import Bedrock
from diagrams.aws.network import VPC
from diagrams.aws.security import IAM, Guardduty, SecurityHub
from diagrams.aws.storage import S3

from _common import EDGE_ATTR, GRAPH_ATTR, NODE_ATTR, OUT_DIR, PLAIN_CLUSTER

with Diagram(
    "AcquireKit: AWS services used (read-only)",
    filename=str(OUT_DIR / "aws-services-map"),
    outformat=["png", "svg"],
    show=False,
    direction="TB",
    graph_attr=GRAPH_ATTR,
    node_attr=NODE_ATTR,
    edge_attr=EDGE_ATTR,
):
    with Cluster("Module 1: Discovery", graph_attr=PLAIN_CLUSTER):
        row1 = [EC2("EC2"), VPC("VPC"), S3("S3"), RDS("RDS"), Lambda("Lambda"), ECS("ECS")]
        row2 = [
            EKS("EKS"),
            IAM("IAM"),
            Cloudformation("CloudFormation"),
            Config("Config"),
            CostExplorer("Cost Explorer"),
        ]
        for top, bottom in zip(row1, row2):  # invisible edges stack the rows
            top >> Edge(style="invis") >> bottom
    with Cluster("Module 2: Security", graph_attr=PLAIN_CLUSTER):
        [SecurityHub("Security Hub"), Guardduty("GuardDuty"), Cloudtrail("CloudTrail")]
    with Cluster("Landing-zone check", graph_attr=PLAIN_CLUSTER):
        [Organizations("Organizations"), ControlTower("Control Tower")]
    with Cluster("Modules 2 and 4: reasoning", graph_attr=PLAIN_CLUSTER):
        Bedrock("Amazon Bedrock\n(Claude Sonnet)")
    with Cluster("Module 5: Tracker", graph_attr=PLAIN_CLUSTER):
        [Config("AWS Config"), Cloudtrail("CloudTrail")]
