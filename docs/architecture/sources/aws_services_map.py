"""AWS services AcquireKit calls, grouped by module (read-only APIs), and what it runs on."""

from _kit import Diagram, save

d = Diagram("aws-services-map", 1260, 960)
d.group("cloud", 20, 20, 1220, 920, "AWS Cloud")

# Module 1: ten collectors
d.group("logical", 60, 80, 1140, 190, "Module 1 Discovery: read-only calls in the acquired account")
m1 = [("ec2", "Amazon EC2"), ("vpc", "Amazon VPC"), ("s3", "Amazon S3"), ("rds", "Amazon RDS"),
      ("lambda", "AWS Lambda"), ("ecs", "Amazon ECS"), ("eks", "Amazon EKS"),
      ("iam", "AWS IAM"), ("cloudformation", "AWS\nCloudFormation"), ("config", "AWS Config"), ("cost-explorer", "AWS Cost\nExplorer")]
for i, (icon, label) in enumerate(m1):
    d.node(f"m1{i}", 130 + 100 * i, 170, icon, label)

d.group("logical", 60, 300, 540, 190, "Module 2 Security")
d.node("sh", 160, 390, "security-hub", "AWS Security Hub")
d.node("gd", 320, 390, "guardduty", "Amazon GuardDuty")
d.node("ct2", 480, 390, "cloudtrail", "AWS CloudTrail")

d.group("logical", 630, 300, 570, 190, "Landing-zone check (parent organization)")
d.node("org", 760, 390, "organizations", "AWS Organizations")
d.node("ctw", 960, 390, "control-tower", "AWS Control Tower")

d.group("logical", 60, 520, 540, 190, "Module 5 Tracker")
d.node("cfg5", 200, 610, "config", "AWS Config")
d.node("ct5", 420, 610, "cloudtrail", "AWS CloudTrail")

d.group("logical", 630, 520, 570, 190, "Modules 2 and 4 reasoning")
d.node("br", 760, 610, "bedrock", "Amazon Bedrock\nClaude Sonnet 4.6")
d.node("sm", 960, 610, "secrets", "AWS Secrets Manager\nExternalId")

d.group("logical", 60, 740, 1140, 190, "AcquireKit's own infrastructure (parent account)")
own = [("agentcore", "Amazon Bedrock\nAgentCore"), ("lambda", "AWS Lambda"), ("s3", "Amazon S3\noutput bucket"),
       ("kms", "AWS KMS"), ("cloudwatch", "Amazon CloudWatch"), ("xray", "AWS X-Ray"),
       ("sns", "Amazon SNS"), ("iam", "AWS IAM")]
for i, (icon, label) in enumerate(own):
    d.node(f"own{i}", 150 + 140 * i, 830, icon, label)
save(d)
