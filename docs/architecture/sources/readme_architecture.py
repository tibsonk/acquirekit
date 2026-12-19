"""README overview: the five modules, the landing-zone check and the accounts they touch."""

from _kit import Diagram, save

d = Diagram("readme-architecture", 1340, 680)
d.group("cloud", 170, 20, 1150, 650, "AWS Cloud")
d.group("account", 195, 70, 830, 580, "Parent account")
d.group("region", 215, 118, 790, 520, "Region")
d.group("account", 1050, 70, 250, 580, "Acquired account")

d.node("op", 85, 350, "client", "Operator")
d.node("m1", 330, 350, "lambda", "AWS Lambda\n1 Discovery", above=True)
d.node("m2", 530, 226, "lambda", "AWS Lambda\n2 Security")
d.node("m3", 530, 350, "lambda", "AWS Lambda\n3 Conflicts")
d.node("lz", 530, 480, "lambda", "AWS Lambda\nlanding-zone")
d.node("m4", 730, 350, "lambda", "AWS Lambda\n4 Merge plan")
d.node("m5", 920, 350, "lambda", "AWS Lambda\n5 Tracker")
d.node("br", 730, 210, "bedrock", "Amazon Bedrock\nClaude Sonnet 4.6", above=True)
d.node("cfg", 1170, 230, "config", "AWS Config")
d.node("role", 1170, 470, "iam", "AcquireKit\nReadOnlyRole", above=True)

d.edge("op", "e", "m1", "w", badge=1, badge_at=(210, 326))
d.edge("m1", "e", "m2", "w", via=[(440, 226)], a_off=-16, badge=2, badge_at=(440, 290))
d.edge("m1", "e", "m3", "w", a_off=0)
d.edge("m1", "e", "lz", "w", via=[(440, 480)], a_off=16)
d.edge("m2", "e", "br", "w", a_off=-16, badge=3, badge_at=(620, 188))
d.edge("m2", "e", "m4", "w", via=[(650, 242)], a_off=16, badge=4, badge_at=(650, 300))
d.edge("m3", "e", "m4", "w")
d.edge("lz", "e", "m4", "w", via=[(650, 480)], a_off=0)
d.edge("m4", "n", "br", "s")
d.edge("m4", "e", "m5", "w", badge=5, badge_at=(825, 326))
d.edge("m5", "e", "cfg", "w", via=[(1038, 230)], a_off=0, dashed=True, badge=6, badge_at=(1038, 290))
d.edge("m1", "s", "role", "s", via=[(330, 590), (1170, 590)], dashed=True, badge=7, badge_at=(700, 568))
save_steps = [
    "The operator starts the scan. Discovery assumes AcquireKitReadOnlyRole (ExternalId required) and builds the inventory.",
    "The inventory goes to Security, Conflicts and the landing-zone check, as typed JSON.",
    "Security sends hard cases to Claude Sonnet 4.6 on Amazon Bedrock and gets a scorecard.",
    "The scorecard, the conflict report and the landing-zone report go to Merge plan.",
    "Merge plan asks Claude for a phased plan and hands the MergePlan to the Tracker.",
    "The Tracker reads AWS Config and CloudTrail signals in the acquired account (read-only).",
    "All reads of the acquired account use the read-only role. Nothing is changed.",
]
for t in save_steps:
    d.step(t)
save(d)
