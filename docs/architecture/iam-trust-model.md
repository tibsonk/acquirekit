# IAM Trust Model

This diagram shows the cross-account IAM trust relationships that enable AcquireKit to perform read-only assessments of acquired AWS environments.

```mermaid
flowchart TB
    subgraph parent["Parent Account"]
        AgentCore["bedrock-agentcore.amazonaws.com"]
        RuntimeRole["AcquireKitAgentCoreRuntimeRole\n(no sts:AssumeRole)"]
        GatewayRole["AcquireKitGatewayRole\n(invoke the 6 tool Lambdas)"]
        LambdaSvc["lambda.amazonaws.com"]
        ToolRoles["AcquireKitDiscoveryRole\nAcquireKitTrackerRole\nAcquireKitLandingZoneRole"]
        OperatorRole["Operator role\n(CLI scans)"]
    end

    subgraph acquired["Acquired Account"]
        ReadOnly["AcquireKitReadOnlyRole"]
        Resources["AWS Resources"]
    end

    AgentCore -- "Trusted by\n(SourceAccount + SourceArn)" --> RuntimeRole
    AgentCore -- "Trusted by\n(SourceAccount + SourceArn)" --> GatewayRole
    LambdaSvc -- "Trusted by" --> ToolRoles
    OperatorRole -- "sts:AssumeRole\n+ ExternalId" --> ReadOnly
    ToolRoles -- "sts:AssumeRole\n+ ExternalId\n(1-hour session limit)" --> ReadOnly
    ReadOnly -- "SecurityAudit\n+ ViewOnlyAccess" --> Resources
    ReadOnly -. "Explicit Deny:\niam:Create*, ec2:Run*,\ns3:Put*, rds:Delete*,\nall mutating actions" .-> Resources
```

![IAM trust model](../images/iam-trust-model.svg)

## Trust Chain Summary

1. **AgentCore** (`bedrock-agentcore.amazonaws.com`) is trusted by `AcquireKitAgentCoreRuntimeRole` and `AcquireKitGatewayRole`. Both trust policies require `aws:SourceAccount`. The Runtime role may call Bedrock (one Claude model and the Guardrail) and the Gateway. The Gateway role may invoke the six tool functions. Neither role has `sts:AssumeRole`.
2. **Lambda** is trusted by `AcquireKitDiscoveryRole`, `AcquireKitTrackerRole` and `AcquireKitLandingZoneRole`. Only these three roles, and any operator role you add to `TrustedRoleArns`, assume `AcquireKitReadOnlyRole` in the acquired account, using `sts:AssumeRole` with a required `ExternalId` condition. The ExternalId is read from Secrets Manager by account alias; the model never sees it. STS sessions are limited to **1 hour** maximum duration.
3. **ReadOnlyRole** grants access to AWS resources through two AWS managed policies:
   - `SecurityAudit` - read access to security configuration
   - `ViewOnlyAccess` - read access to resource metadata
4. An **explicit Deny** inline policy blocks all mutating actions (`iam:Create*`, `ec2:Run*`, `s3:Put*`, `rds:Delete*`, etc.), ensuring AcquireKit can never modify customer resources regardless of any future policy changes.
