"""Overall system: parent account services and the cross-account read paths."""

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.compute import EC2, ECS, Lambda
from diagrams.aws.database import RDS
from diagrams.aws.general import User
from diagrams.aws.management import ControlTower, Organizations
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
        runtime = Bedrock("AgentCore Runtime\n(agent code)")
        gateway = Bedrock("AgentCore Gateway\n(IAM auth)")
        with Cluster("Lambda tools (Gateway targets)"):
            discovery = Lambda("discovery")
            security = Lambda("security")
            conflicts = Lambda("conflicts")
            landing = Lambda("landing-zone")
            merge = Lambda("merge-plan")
            tracker = Lambda("tracker")
        disc_role = IAMRole("AcquireKit\nDiscoveryRole")
        lz_role = IAMRole("AcquireKit\nLandingZoneRole")
        operator_role = IAMRole("Operator role\n(CLI scans)")
        sts = IdentityAndAccessManagementIamAWSSts("AWS STS")
        model = Bedrock("Claude Sonnet")
        with Cluster("Parent organization (read-only)"):
            orgs = Organizations("Organizations")
            ct = ControlTower("Control Tower")
    with Cluster("Acquired management account", graph_attr=ACQUIRED_CLUSTER):
        mgmt_role = IAMRole("AcquireKit\nReadOnlyRole")
    with Cluster("Acquired member account", graph_attr=ACQUIRED_CLUSTER):
        ro_role = IAMRole("AcquireKit\nReadOnlyRole")
        svc = [EC2("EC2 / VPC"), S3("S3"), RDS("RDS"), ECS("ECS / EKS")]
    operator >> Edge(label="invoke") >> runtime
    runtime >> Edge(label="InvokeModel") >> model
    runtime >> Edge(label="SigV4") >> gateway
    for t in (discovery, security, conflicts, landing, merge, tracker):
        gateway >> t
    merge >> Edge(label="InvokeModel") >> model
    discovery >> disc_role >> sts
    landing >> lz_role
    lz_role >> Edge(label="AssumeRole", color="#D13212", penwidth="2") >> sts
    lz_role >> Edge(style="dashed", label="list / get") >> orgs
    lz_role >> Edge(style="dashed") >> ct
    sts >> Edge(label="AssumeRole + ExternalId", color="#D13212", penwidth="2") >> ro_role
    operator >> Edge(label="CLI") >> operator_role
    operator_role >> Edge(label="hop 1: list members", color="#D13212", penwidth="2") >> mgmt_role
    operator_role >> Edge(label="hop 2: scan", color="#D13212", penwidth="2") >> ro_role
    for s in svc:
        ro_role >> Edge(style="dashed", color="#147EBA") >> s
