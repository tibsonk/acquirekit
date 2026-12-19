"""Module 1 detail: entry points, role assumption (two hops) and collectors."""

from _kit import Diagram, save

d = Diagram("module-1-discovery", 1640, 930)
d.group("cloud", 170, 20, 1450, 890, "AWS Cloud")
d.group("account", 195, 70, 480, 820, "Parent account")
d.group("region", 215, 118, 440, 750, "Region")
d.group("account", 710, 70, 890, 250, "Acquired organization management account")
d.group("account", 710, 350, 890, 540, "Acquired member account")
d.group("region", 880, 410, 700, 275, "Region (each enabled Region)")

d.node("op", 85, 480, "client", "Operator (CLI)")
d.node("gw", 290, 400, "agentcore", "Amazon Bedrock\nAgentCore Gateway", above=True)
d.node("disc", 460, 400, "lambda", "AWS Lambda\ndiscovery")
d.node("sm", 460, 230, "secrets", "AWS Secrets Manager\nExternalId", above=True)
d.node("sts", 590, 400, "sts", "AWS STS")
d.node("mgr", 810, 215, "iam", "AcquireKit\nReadOnlyRole")
d.node("mr", 810, 600, "iam", "AcquireKit\nReadOnlyRole")
d.node("orgs", 1010, 215, "organizations", "AWS Organizations")
reg = [("ec2", "Amazon EC2"), ("vpc", "Amazon VPC"), ("rds", "Amazon RDS"), ("lambda", "AWS Lambda"),
       ("ecs", "Amazon ECS"), ("eks", "Amazon EKS"), ("cloudformation", "AWS\nCloudFormation")]
for i, (ic, lb) in enumerate(reg):
    d.node(f"r{i}", 960 + 90 * i, 540, ic, lb)
d.group("logical_bottom", 900, 710, 440, 160, "Global services")
glob = [("s3", "Amazon S3"), ("iam", "AWS IAM"), ("config", "AWS Config"), ("cost-explorer", "AWS Cost\nExplorer")]
for i, (ic, lb) in enumerate(glob):
    d.node(f"g{i}", 970 + 100 * i, 770, ic, lb)

d.edge("gw", "e", "disc", "w", a_off=-12, b_off=-12, badge=1, badge_at=(380, 376))
d.edge("op", "e", "disc", "w", via=[(380, 480), (380, 412)], b_off=12)
d.edge("disc", "n", "sm", "s", dashed=True, badge=2, badge_at=(486, 330))
d.edge("disc", "e", "sts", "w", badge=3, badge_at=(525, 376))
d.edge("sts", "e", "mgr", "w", via=[(690, 215)], a_off=-10, badge=4, badge_at=(740, 191))
d.edge("sts", "e", "mr", "w", via=[(690, 600)], a_off=10, badge=5, badge_at=(740, 576))
d.edge("mgr", "e", "orgs", "w", dashed=True, badge=6, badge_at=(910, 191))
for i in range(len(reg)):
    d.edge("mr", "n", f"r{i}", "n", via=[(810, 470), (960 + 90 * i, 470)], dashed=True,
           badge=7 if i == 0 else None, badge_at=(840, 446))
for i in range(len(glob)):
    d.edge("mr", "e", f"g{i}", "n", via=[(870, 698), (970 + 100 * i, 698)], a_off=10, dashed=True,
           badge=8 if i == 0 else None, badge_at=(900, 674))
d.step("The Gateway calls the discovery tool (or the operator runs the CLI scan).")
d.step("The tool reads the ExternalId for the account from AWS Secrets Manager.")
d.step("The tool asks AWS STS for a session. Sessions last at most one hour; the tool asks again when needed.")
d.step("Hop 1: STS assumes AcquireKitReadOnlyRole in the acquired management account (ExternalId required).")
d.step("Hop 2: STS assumes AcquireKitReadOnlyRole in each acquired member account (ExternalId required).")
d.step("The management role lists the member accounts in AWS Organizations (read-only).")
d.step("Per-Region collectors read EC2, VPC, RDS, Lambda, ECS, EKS and CloudFormation. One failure is logged and the scan goes on.")
d.step("Global collectors read S3, IAM, Config and Cost Explorer (read-only).")
save(d)
