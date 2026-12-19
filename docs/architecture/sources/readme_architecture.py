"""README overview: the five modules, the landing-zone check and the accounts they touch."""

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.compute import Lambda
from diagrams.aws.general import User
from diagrams.aws.management import Config
from diagrams.aws.ml import Bedrock
from diagrams.aws.security import IAMRole

from _common import ACQUIRED_CLUSTER, EDGE_ATTR, GRAPH_ATTR, NODE_ATTR, OUT_DIR, PARENT_CLUSTER

with Diagram(
    "AcquireKit: architecture overview",
    filename=str(OUT_DIR / "readme-architecture"),
    outformat=["png", "svg"],
    show=False,
    direction="LR",
    graph_attr=GRAPH_ATTR,
    node_attr=NODE_ATTR,
    edge_attr=EDGE_ATTR,
):
    operator = User("Operator")
    with Cluster("Parent account", graph_attr=PARENT_CLUSTER):
        m1 = Lambda("1 Discovery")
        m2 = Lambda("2 Security")
        m3 = Lambda("3 Conflicts")
        m4 = Lambda("4 Merge plan")
        m5 = Lambda("5 Tracker")
        lz = Lambda("Landing-zone\ncheck")
        model = Bedrock("Claude Sonnet")
    with Cluster("Acquired account", graph_attr=ACQUIRED_CLUSTER):
        role = IAMRole("AcquireKit\nReadOnlyRole")
        cfg = Config("AWS Config")
    operator >> m1
    m1 >> Edge(label="AssumeRole", color="#D13212") >> role
    m1 >> Edge(label="inventory") >> m2
    m1 >> Edge(label="inventory") >> m3
    m2 >> Edge(label="scorecard") >> m4
    m3 >> Edge(label="conflicts") >> m4
    m1 >> Edge(label="inventory") >> lz
    lz >> Edge(label="readiness") >> m4
    m2 >> Edge(label="reasoning") >> model
    m4 >> Edge(label="plan") >> model
    m4 >> Edge(label="merge plan") >> m5
    m5 >> Edge(label="read signals", style="dashed") >> cfg
