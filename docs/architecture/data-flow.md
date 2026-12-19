# AcquireKit Data Flow

This diagram shows how data flows through the AcquireKit pipeline, from the initial cross-account access into the acquired AWS environment through all five modules to the final integration tracker dashboard.

```mermaid
flowchart LR
    AcquiredAccount[Acquired Account] -->|STS AssumeRole| M1[Module 1: Discovery]

    M1 -->|EnvironmentInventory| M2[Module 2: Security Assessment]
    M1 -->|EnvironmentInventory| M3[Module 3: Conflict Detection]

    ParentBaseline[Parent Baseline] --> M2
    ParentBaseline --> M3

    OrgState[Parent Organization\n+ Control Tower] -->|collect-org| LZ[Landing-zone check]
    M1 -->|EnvironmentInventory| LZ
    LZ -->|LandingZoneReport| M4

    M2 -->|SecurityScorecard| M4[Module 4: Merge Plan Generation\n Claude on Bedrock]
    M3 -->|ConflictReport| M4

    M4 -->|MergePlan| M5[Module 5: Integration Tracker]

    M5 -->|polls AWS Config| ConfigSignals[AWS Config + CloudTrail]
    ConfigSignals --> M5

    M5 -->|TrackerStatus| Dashboard[Tracker Dashboard]
```

## Flow Description

1. **Entry Point**: The acquired company's AWS account is accessed via `sts:AssumeRole` with an ExternalId. The assumed role (`AcquireKitReadOnlyRole`) grants read-only access with explicit deny on all mutating actions.

2. **Module 1 (Discovery)**: Scans the acquired account and produces an `EnvironmentInventory` — a complete catalog of resources, networking, IAM, and workloads.

3. **Module 2 (Security Assessment)**: Receives the `EnvironmentInventory` and compares it against the `Parent Baseline` security policies. Produces a `SecurityScorecard` with severity-rated findings.

4. **Module 3 (Conflict Detection)**: Receives the `EnvironmentInventory` and compares it against the `Parent Baseline` infrastructure (CIDR ranges, naming conventions, IAM policies). Produces a `ConflictReport` identifying overlaps and contradictions.

5. **Landing-zone check** (optional): reads the parent Organization and Control Tower and the acquired account's state, and produces a `LandingZoneReport` (findings and a suggested target OU). See [Landing-zone check](landing-zone.md).

5. **Module 4 (Merge Plan Generation)**: Uses Claude on Amazon Bedrock to synthesize the `SecurityScorecard`, `ConflictReport` and (when present) `LandingZoneReport` into a phased `MergePlan` with prioritized remediation steps.

6. **Module 5 (Integration Tracker)**: Takes the `MergePlan` and monitors remediation progress by polling AWS Config and CloudTrail for compliance signals. Outputs a `TrackerStatus` dashboard showing completion status per action item.
