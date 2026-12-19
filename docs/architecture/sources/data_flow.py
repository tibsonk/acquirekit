"""Data flow: modules exchange only typed JSON documents."""

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.compute import Lambda
from diagrams.aws.general import User
from diagrams.aws.management import Cloudtrail, Config, ControlTower, Organizations
from diagrams.aws.ml import Bedrock
from diagrams.aws.storage import S3

from _common import EDGE_ATTR, GRAPH_ATTR, NODE_ATTR, OUT_DIR, PARENT_CLUSTER

with Diagram(
    "AcquireKit: data flow",
    filename=str(OUT_DIR / "data-flow"),
    outformat=["png", "svg"],
    show=False,
    direction="LR",
    graph_attr=GRAPH_ATTR,
    node_attr=NODE_ATTR,
    edge_attr=EDGE_ATTR,
):
    operator = User("Operator\n(reads JSON + Markdown)")
    reports = S3("Report files\n(output dir)")
    with Cluster(
        "Acquired account (read-only)", graph_attr={"bgcolor": "#E8F3FA", "pencolor": "#147EBA"}
    ):
        cfg = Config("Config")
        trail = Cloudtrail("CloudTrail")
    with Cluster(
        "Parent organization (read-only)", graph_attr={"bgcolor": "#E8F3FA", "pencolor": "#147EBA"}
    ):
        orgs = Organizations("Organizations\n(OUs, SCPs, RCPs)")
        ct = ControlTower("Control Tower\n(controls, baselines)")
    with Cluster("Parent account", graph_attr=PARENT_CLUSTER):
        lz = Lambda("Landing-zone check")
        m1 = Lambda("1 Discovery")
        m3 = Lambda("3 Conflicts")
        m2 = Lambda("2 Security")
        m4 = Lambda("4 Merge plan")
        m5 = Lambda("5 Tracker")
        model = Bedrock("Claude Sonnet")
    m1 >> Edge(label="EnvironmentInventory") >> m2
    m1 >> Edge(label="EnvironmentInventory") >> m3
    m2 >> Edge(label="SecurityScorecard") >> m4
    m3 >> Edge(label="ConflictReport") >> m4
    orgs >> Edge(style="dashed", label="OrganizationSnapshot") >> lz
    ct >> Edge(style="dashed") >> lz
    m1 >> Edge(label="EnvironmentInventory") >> lz
    lz >> Edge(label="LandingZoneReport") >> m4
    m4 >> Edge(label="MergePlan") >> m5
    m4 >> Edge(label="prompt / plan", style="dashed", constraint="false") >> model
    m2 >> Edge(label="prompt / findings", style="dashed", constraint="false") >> model
    cfg >> Edge(style="dashed") >> m1
    cfg >> Edge(style="dashed", label="status") >> m5
    trail >> Edge(style="dashed") >> m5
    m5 >> Edge(label="TrackerStatus") >> reports
    reports >> operator
