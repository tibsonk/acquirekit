"""Overall system: AgentCore Runtime and Gateway, the Lambda tools, and the read paths."""

from _kit import Diagram, save

d = Diagram("acquirekit-overall", 1780, 1040)
d.group("cloud", 170, 20, 1590, 1000, "AWS Cloud")
d.group("account", 195, 70, 1100, 920, "Parent account")
d.group("region", 215, 118, 1060, 850, "Region")
d.group("logical", 575, 150, 250, 740, "Lambda tools (Gateway targets)")
d.group("logical", 225, 700, 340, 200, "Observability")
d.group("account", 1330, 70, 410, 250, "Parent organization management account")
d.group("account", 1330, 350, 410, 190, "Acquired organization management account")
d.group("account", 1330, 570, 410, 420, "Acquired member account")

d.node("op", 85, 480, "client", "Operator")
d.node("rt", 300, 480, "agentcore", "Amazon Bedrock\nAgentCore Runtime", above=True)
d.node("gw", 490, 480, "agentcore", "Amazon Bedrock\nAgentCore Gateway", above=True)
rows = [("lz", 215, "landing-zone"), ("disc", 330, "discovery"), ("trk", 445, "tracker"),
        ("con", 560, "conflicts"), ("sec", 675, "security"), ("mp", 790, "merge-plan")]
for key, y, name in rows:
    d.node(key, 700, y, "lambda", f"AWS Lambda\n{name}")
d.node("cw", 300, 800, "cloudwatch", "Amazon CloudWatch")
d.node("xr", 460, 800, "xray", "AWS X-Ray")
d.node("sm", 1060, 306, "secrets", "AWS Secrets Manager\nExternalId")
d.node("sts", 1060, 470, "sts", "AWS STS")
d.node("br", 1060, 732, "bedrock", "Amazon Bedrock\nClaude Sonnet 4.6\n+ Guardrail")
d.node("s3", 1060, 880, "s3", "Amazon S3\noutput bucket")
d.node("kms", 1200, 880, "kms", "AWS KMS key")
d.node("org", 1400, 215, "organizations", "AWS Organizations")
d.node("ct", 1590, 215, "control-tower", "AWS Control Tower")
d.node("mgr", 1400, 430, "iam", "AcquireKit\nReadOnlyRole")
d.node("mr", 1400, 700, "iam", "AcquireKit\nReadOnlyRole")
d.node("ec2", 1620, 650, "ec2", "Amazon EC2")
d.node("rds", 1620, 770, "rds", "Amazon RDS")
d.node("s3b", 1620, 890, "s3", "Amazon S3")

d.edge("op", "e", "rt", "w", badge=1, badge_at=(140, 456))
d.edge("rt", "e", "gw", "w", badge=2, badge_at=(400, 456))
for key, y, _ in rows:
    d.edge("gw", "e", key, "w", via=[(558, y)], badge=3 if key == "lz" else None, badge_at=(535, 380))
d.edge("rt", "s", "cw", "n", dashed=True)
d.edge("kms", "w", "s3", "e", dashed=True)
for key, y, _ in rows:
    d.edge(key, "e", "s3", "w", via=[(860, 880)], a_off=24)
d.edge("lz", "e", "ct", "n", via=[(1312, 223), (1312, 140)], a_off=8, dashed=True)
d.edge("lz", "e", "org", "w", a_off=0, dashed=True, badge=7, badge_at=(1150, 190))
d.edge("disc", "e", "sm", "w", a_off=-24, dashed=True, badge=5, badge_at=(1000, 286))
for key in ("disc", "trk"):
    d.edge(key, "e", "sts", "w", via=[(930, 470)], a_off=-8)
d.edge("lz", "e", "sts", "w", via=[(930, 470)], a_off=-24)
d.edge("sec", "e", "br", "w", via=[(960, 732)], a_off=-8, badge=4, badge_at=(990, 700))
d.edge("mp", "e", "br", "w", via=[(960, 732)], a_off=-8)
d.edge("sts", "e", "mgr", "w", via=[(1260, 458), (1260, 430)], a_off=-12)
d.edge("sts", "e", "mr", "w", via=[(1240, 482), (1240, 700)], a_off=12, badge=6, badge_at=(1215, 580))
for k, y in (("ec2", 650), ("rds", 770), ("s3b", 890)):
    d.edge("mr", "e", k, "w", via=[(1510, y)], dashed=True)
d.step("The operator calls the AgentCore Runtime with a signed request (IAM SigV4).")
d.step("The Runtime agent (Claude through Amazon Bedrock) lists the tools of the AgentCore Gateway.")
d.step("The Gateway calls one of six Lambda tools. Each tool passes files through the output bucket.")
d.step("security and merge-plan call Claude Sonnet 4.6 on Amazon Bedrock, with a Guardrail.")
d.step("discovery, tracker and landing-zone read the ExternalId from Secrets Manager, then call STS.")
d.step("STS issues a short session for the read-only role in the acquired account (ExternalId required).")
d.step("landing-zone also reads AWS Organizations and AWS Control Tower in the parent organization.")
save(d)
