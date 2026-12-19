# Amazon Bedrock AgentCore design

AcquireKit runs its agent on Amazon Bedrock AgentCore. The agent runs on **AgentCore Runtime** as a zip (direct code deployment, the default) or as a container image. It reaches the six Lambda tools through an **AgentCore Gateway**. This page records what was checked in the AWS documentation (December 2026) and why the design looks the way it does.

## What was confirmed

| Question | Answer | Source |
|---|---|---|
| Which CloudFormation resources exist? | `AWS::BedrockAgentCore::Runtime`, `Gateway`, `GatewayTarget` (plus others such as `Memory`, `Harness`, `WorkloadIdentity`) | [AgentCore resource types](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/AWS_BedrockAgentCore.html) |
| Which CDK constructs exist? | `aws-cdk-lib` 2.279.0 ships L1 constructs `CfnRuntime`, `CfnGateway`, `CfnGatewayTarget` in `aws_cdk.aws_bedrockagentcore`. An L2 library exists only as the alpha package `aws-cdk.aws-bedrock-agentcore-alpha`. The project uses the stable L1 constructs, so `aws-cdk-lib` did not need an upgrade. | checked by importing the installed library |
| Runtime properties | `AgentRuntimeArtifact.ContainerConfiguration.ContainerUri` or `AgentRuntimeArtifact.CodeConfiguration` (`Code.S3` with `Bucket` and `Prefix`, `Runtime` such as `PYTHON_3_13`, `EntryPoint` of one or two strings), `AgentRuntimeName` (letters, digits, underscore), `RoleArn`, `NetworkConfiguration.NetworkMode`, `ProtocolConfiguration` (`HTTP`, `MCP`, `A2A`, `AGUI`), `AuthorizerConfiguration.CustomJWTAuthorizer`, `EnvironmentVariables` | [Runtime](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-runtime.html) |
| Gateway properties | `AuthorizerType` (`AWS_IAM`, `CUSTOM_JWT`, `NONE`, `AUTHENTICATE_ONLY`), `ProtocolType` `MCP`, `RoleArn`, optional `KmsKeyArn`. Gateway names allow letters, digits and single hyphens. | [Gateway](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-gateway.html) |
| Target properties | `TargetConfiguration.Mcp.Lambda` with `LambdaArn` and `ToolSchema.InlinePayload`; credential provider type `GATEWAY_IAM_ROLE` | [GatewayTarget](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-gatewaytarget.html) |
| Lambda event shape | The event is the flat map of tool arguments. The tool name is in `context.client_context.custom["bedrockAgentCoreToolName"]` as `<target>___<tool>`. The function returns plain JSON. | [Lambda targets](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html) |
| Gateway role | Trust `bedrock-agentcore.amazonaws.com` with `aws:SourceAccount` and `aws:SourceArn` of the gateway. Needs `lambda:InvokeFunction` on the target functions. | [Gateway permissions](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-prerequisites-permissions.html) |
| Runtime role | Trust `bedrock-agentcore.amazonaws.com` with `aws:SourceAccount` and `aws:SourceArn`. Needs ECR pull, logs, X-Ray, CloudWatch metrics (namespace `bedrock-agentcore`), workload access tokens, Bedrock invoke. | [Runtime permissions](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-permissions.html) |
| Direct code deployment | A zip with the code and its Linux arm64 dependencies (installed with `pip --platform manylinux2014_aarch64 --only-binary=:all:`). Entry point is a `.py` file at the zip root. Limits: 250 MB zipped, 750 MB unzipped. Python 3.10 to 3.14 on Amazon Linux 2023. Files need 644 (755 for directories and executables). No `__pycache__`. | [Direct code deployment](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-get-started-code-deploy.html), [Python](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-get-started-code-deploy-python.html), [runtimes](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-code-deploy-supported-runtimes.html), [CodeConfiguration](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-bedrockagentcore-runtime-codeconfiguration.html) |
| Container contract | HTTP protocol: `POST /invocations` and `GET /ping` on port 8080. **arm64 by default.** | [Service contract](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-service-contract.html) |
| Inbound auth | Calling a gateway with IAM needs `bedrock-agentcore:InvokeGateway` on the gateway ARN. Requests are signed with SigV4. | [Inbound auth](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html) |
| Observability | Runtime adds its own OpenTelemetry variables. Code needs `aws-opentelemetry-distro` and `opentelemetry-instrument`. Spans in CloudWatch need Transaction Search enabled once per account. Metrics are in namespace `AWS/Bedrock-AgentCore`. | [Observability](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/observability-configure.html) |
| Quotas | Zip 250 MB. Docker image 2 GB (platform V1) or 10 GB (V2). Request timeout 15 minutes. Payload 100 MB. | [Quotas](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html) |
| SDKs | Agent app: `bedrock-agentcore` (`BedrockAgentCoreApp`) and Strands Agents. SigV4 MCP client for the gateway: `mcp-proxy-for-aws`. | [Strands Agents](https://strandsagents.com/), [mcp-proxy-for-aws](https://github.com/aws/mcp-proxy-for-aws) |

## Resulting design

```text
operator ──InvokeAgentRuntime (SigV4)──> AgentCore Runtime (zip or container, arm64)
                                            │  Claude via inference profile (+ Guardrail)
                                            └─ MCP over SigV4 ─> AgentCore Gateway (AWS_IAM)
                                                                    └─ 6 Lambda targets
                                                                         discovery, tracker, landing-zone ─ sts:AssumeRole ─> acquired account
```

![Overall system](../images/acquirekit-overall.svg)

| Part | Where | Notes |
|---|---|---|
| Agent app | `acquirekit/agent/runtime/` | Strands agent. `app.py` is the Runtime entry point. `agent.py` builds the agent and the Gateway client. |
| Package (default) | `deploy/cdk/stacks/agent_package.py` | Pinned requirements as arm64 wheels, `main.py` entry point, reproducible zip, size check. CDK uploads it as a file asset. No Docker. |
| Image (opt-in) | `acquirekit/agent/runtime/Dockerfile` | Pinned base digest, pinned requirements, non-root user, arm64. CDK builds it with `DockerImageAsset` when the context `agentRuntimeMode=container` is set. |
| Gateway and targets | `deploy/cdk/stacks/agentcore_stack.py` | Tool schemas come from `acquirekit/agent/gateway_tools.json`, generated by `acquirekit/agent/tool_schemas.py`. |
| Gateway role | `AcquireKitGatewayRole` (`iam_stack.py`) | Invokes only the six functions. The functions also carry a resource policy that allows only this role. |
| Runtime role | `AcquireKitAgentCoreRuntimeRole` (`agentcore_stack.py`) | No `sts:AssumeRole`, no Lambda, no Secrets Manager. S3 only in zip mode: `s3:GetObject` on the one package object. |
| Tools | `acquirekit/agent/tools/` | `lambda_handler` takes the Gateway event. `acquirekit/agent/lambda_utils.py` is the adapter. |

## Why it differs from the first draft

- **JWT is on the Runtime, not the Gateway.** A Gateway has one authorizer type. Only the Runtime calls the Gateway, and a JWT Gateway would force the agent to hold an OAuth client secret. The Gateway therefore stays on IAM. The optional Cognito (or other OIDC) JWT protects who may invoke the agent: set the CDK context values `runtime_jwt_discovery_url` and `runtime_jwt_allowed_clients`.
- **Lambda resource policy has no `source_arn`.** The caller is the Gateway service role. A role session does not carry `aws:SourceArn`, so a condition would block it. The policy names the role as principal. The role's trust policy holds the `aws:SourceAccount` and `aws:SourceArn` conditions.
- **Tools pass files through S3.** Lambda invocations do not share a disk, so each tool uploads its output files to the outputs bucket and returns `s3://` URIs. Path arguments must be URIs of that bucket. The existing per-prefix bucket grants already allowed this.
- **Cross-account access did not move.** Only the `discovery` and `tracker` Lambdas assume the customer role, so the customer templates keep their principals and parameters.

## Not proven against a live account

- The `aws:SourceArn` pattern on the Runtime role trust (`arn:aws:bedrock-agentcore:<region>:<account>:*`, as in the AWS example) and on the Gateway role (`gateway/acquirekit-gateway-*`).
- The gateway alarm dimension (`Resource` = gateway ARN), taken from the AgentCore metrics page.
- Runtime log groups are created by AgentCore and use the default CloudWatch Logs encryption. To use the project key, run `aws logs associate-kms-key` after the first deploy (see the [deployment guide](../DEPLOYMENT_AGENT_GUIDE.md)).
- Whether AgentCore reads the zip with the Runtime role or the caller's credentials (the role has `s3:GetObject` on the one object either way), the `opentelemetry-instrument` console script start from the zip root, and the container build and start. The image contents were checked by importing the app from a copy of exactly the files the Dockerfile copies.

## Migration from Bedrock Agents

Earlier versions used a Bedrock agent (`AWS::Bedrock::Agent`) with Lambda action groups and `AcquireKitAgentExecutionRole`. Those are gone. The Lambda event shape changed from `parameters` lists to a flat map, and `ACQUIREKIT_AGENT_ROLE_ARN` is replaced by `ACQUIREKIT_AGENT_RUNTIME_ARN`. Deploying this version over an older stack removes the old agent and role. See the changelog.
