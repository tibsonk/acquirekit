# IAM Trust Model

This diagram shows the cross-account IAM trust relationships that enable AcquireKit to perform read-only assessments of acquired AWS environments.

```mermaid
flowchart TB
    subgraph parent["Parent Account"]
        AgentRole["AcquireKitAgentExecutionRole"]
        Bedrock["Amazon Bedrock\n(Claude Sonnet)"]
    end

    subgraph acquired["Acquired Account"]
        ReadOnly["AcquireKitReadOnlyRole"]
        Resources["AWS Resources"]
    end

    Bedrock -- "Trusted by" --> AgentRole
    AgentRole -- "sts:AssumeRole\n+ ExternalId\n(1-hour session limit)" --> ReadOnly
    ReadOnly -- "SecurityAudit\n+ ViewOnlyAccess" --> Resources
    ReadOnly -. "Explicit Deny:\niam:Create*, ec2:Run*,\ns3:Put*, rds:Delete*,\nall mutating actions" .-> Resources
```

## Trust Chain Summary

1. **Amazon Bedrock** is trusted by `AcquireKitAgentExecutionRole` via the service principal `bedrock.amazonaws.com` in the role's trust policy.
2. **AgentExecutionRole** assumes `AcquireKitReadOnlyRole` in the acquired account using `sts:AssumeRole` with a required `ExternalId` condition. STS sessions are limited to **1 hour** maximum duration.
3. **ReadOnlyRole** grants access to AWS resources through two AWS managed policies:
   - `SecurityAudit` - read access to security configuration
   - `ViewOnlyAccess` - read access to resource metadata
4. An **explicit Deny** inline policy blocks all mutating actions (`iam:Create*`, `ec2:Run*`, `s3:Put*`, `rds:Delete*`, etc.), ensuring AcquireKit can never modify customer resources regardless of any future policy changes.
