"""High-level architecture: operator, parent account, acquired account."""

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.compute import Lambda
from diagrams.aws.general import User
from diagrams.aws.ml import Bedrock
from diagrams.aws.security import IAMRole

from _common import ACQUIRED_CLUSTER, EDGE_ATTR, GRAPH_ATTR, NODE_ATTR, OUT_DIR, PARENT_CLUSTER

with Diagram(
    "AcquireKit: high-level architecture",
    filename=str(OUT_DIR / "high-level-architecture"),
    outformat=["png", "svg"],
    show=False,
    direction="LR",
    graph_attr=GRAPH_ATTR,
    node_attr=NODE_ATTR,
    edge_attr=EDGE_ATTR,
):
    operator = User("Integration\nengineer")
    with Cluster("Parent account", graph_attr=PARENT_CLUSTER):
        agent = Lambda("AcquireKit tools\n(5 modules +\nlanding-zone check)")
        exec_role = IAMRole("AcquireKit\nDiscoveryRole")
        model = Bedrock("Claude Sonnet\non Bedrock")
    with Cluster("Acquired account", graph_attr=ACQUIRED_CLUSTER):
        ro_role = IAMRole("AcquireKitReadOnlyRole\n(explicit Deny on writes)")
    operator >> Edge(label="runs") >> agent
    agent >> Edge(label="InvokeModel") >> model
    agent >> Edge(label="uses") >> exec_role
    (
        exec_role
        >> Edge(label="sts:AssumeRole\n+ ExternalId (1 h)", color="#D13212", penwidth="2")
        >> ro_role
    )
