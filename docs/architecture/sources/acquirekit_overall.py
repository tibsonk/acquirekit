"""Overall system: parent account services and the cross-account read paths."""

from diagrams import Cluster, Diagram
from diagrams.aws.compute import EC2, ECS, Lambda
from diagrams.aws.database import RDS
from diagrams.aws.general import User
from diagrams.aws.management import ControlTower, Organizations
from diagrams.aws.ml import Bedrock
from diagrams.aws.security import IAMRole, IdentityAndAccessManagementIamAWSSts
from diagrams.aws.storage import S3

from _common import ACQUIRED_CLUSTER, EDGE_ATTR, edge, GRAPH_ATTR, NODE_ATTR, OUT_DIR, PARENT_CLUSTER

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
    operator >> edge(label="invoke") >> runtime
    runtime >> edge(label="InvokeModel\n\n") >> model
    runtime >> edge(label="SigV4") >> gateway
    for t in (discovery, security, conflicts, landing, merge, tracker):
        gateway >> edge() >> t
    merge >> edge(label="InvokeModel") >> model
    discovery >> edge() >> disc_role >> edge(label="AssumeRole") >> sts
    landing >> edge() >> lz_role
    lz_role >> edge(label="AssumeRole\n\n", color="#D13212", penwidth="2") >> sts
    lz_role >> edge(label="list / get", style="dashed") >> orgs
    lz_role >> edge(style="dashed") >> ct
    sts >> edge(label="   AssumeRole + ExternalId   ", color="#D13212", penwidth="2") >> ro_role
    operator >> edge(label="CLI") >> operator_role
    operator_role >> edge(label="hop 1: list members\n\n", color="#D13212", penwidth="2") >> mgmt_role
    operator_role >> edge(label="hop 2: scan\n\n", color="#D13212", penwidth="2") >> ro_role
    for s in svc:
        ro_role >> edge(style="dashed", color="#147EBA") >> s
