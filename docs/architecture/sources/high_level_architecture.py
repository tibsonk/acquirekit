"""High-level architecture: operator, parent account and one acquired account."""

from _kit import Diagram, save

d = Diagram("high-level-architecture", 1330, 560)
d.group("cloud", 170, 20, 1140, 520, "AWS Cloud")
d.group("account", 195, 70, 760, 450, "Parent account")
d.group("region", 215, 118, 720, 380, "Region")
d.group("account", 990, 70, 295, 450, "Acquired account")

d.node("op", 85, 300, "client", "Operator")
d.node("rt", 300, 300, "agentcore", "Amazon Bedrock\nAgentCore Runtime", above=True)
d.node("gw", 470, 300, "agentcore", "Amazon Bedrock\nAgentCore Gateway", above=True)
d.node("lam", 640, 300, "lambda", "AWS Lambda\nsix tools")
d.node("br", 830, 190, "bedrock", "Amazon Bedrock\nClaude Sonnet 4.6")
d.node("sts", 830, 300, "sts", "AWS STS")
d.node("s3", 830, 410, "s3", "Amazon S3\noutput bucket")
d.node("role", 1130, 300, "iam", "AcquireKit\nReadOnlyRole")

d.edge("op", "e", "rt", "w", badge=1, badge_at=(150, 276))
d.edge("rt", "e", "gw", "w", badge=2, badge_at=(385, 276))
d.edge("gw", "e", "lam", "w", badge=3, badge_at=(555, 276))
d.edge("lam", "e", "br", "w", via=[(735, 190)], a_off=-12, badge=4, badge_at=(760, 168))
d.edge("lam", "e", "sts", "w", a_off=0, badge=5, badge_at=(760, 276))
d.edge("lam", "e", "s3", "w", via=[(735, 410)], a_off=12, badge=6, badge_at=(760, 388))
d.edge("sts", "e", "role", "w", badge=7, badge_at=(1030, 276))
d.step("The operator calls the AgentCore Runtime (signed request).")
d.step("The Runtime agent reaches the AgentCore Gateway over MCP, signed with IAM.")
d.step("The Gateway calls the Lambda tools: discovery, security, conflicts, landing-zone, merge-plan, tracker.")
d.step("Two tools call Claude Sonnet 4.6 on Amazon Bedrock, with a Guardrail.")
d.step("Three tools read the ExternalId from Secrets Manager and ask AWS STS for a session (one hour at most).")
d.step("Every tool writes reports to the KMS-encrypted output bucket.")
d.step("STS issues a session for AcquireKitReadOnlyRole in the acquired account (ExternalId required, writes denied).")
save(d)
