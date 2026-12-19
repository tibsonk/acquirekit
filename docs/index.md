# AcquireKit

AcquireKit assesses an acquired company's AWS account and plans its merge into a parent company's AWS setup. It only reads. It never changes an account.

Five modules: Discovery, Security posture, Conflict detection, Merge plan (Claude on Amazon Bedrock), Integration tracker.

!!! note "Status"
    All modules are built and tested with moto or mocks. A live test on three AWS accounts passed for discovery, conflict detection, the landing-zone check and the deployed agent; some scenarios are open. AcquireKit is not an official AWS product.

## Start here

| I want to | Read |
|---|---|
| Try it without an AWS account | [Quickstart](QUICKSTART.md) |
| Install and configure it | [Setup](SETUP.md) |
| See how it fits together | [Architecture](ARCHITECTURE.md) |
| Onboard a customer account | [Customer guide](CUSTOMER_GUIDE.md) |
| Run an engagement | [Operator playbook](OPERATOR_PLAYBOOK.md) |
| Deploy the agent | [Deployment agent guide](DEPLOYMENT_AGENT_GUIDE.md) |
| Read the full technical spec | [Technical specification](AcquireKit_Technical_Specification.md) |
