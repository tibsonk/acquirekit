# AcquireKit Product Context

## What This Is
AcquireKit is an AI-powered tool that automates the assessment and integration planning of acquired company AWS environments into a parent company's existing AWS infrastructure. It compresses 4-12 weeks of manual M&A cloud integration work into under 1 week.

## Who It's For
Engineers and infrastructure teams managing M&A AWS integrations, particularly serial acquirers who complete several acquisitions a year.

## Problem It Solves
When Company A acquires Company B, Company B's AWS accounts (resources, IAM roles, networking, security policies, workloads) must be merged into Company A's infrastructure. Today this is manual: log into accounts, export to spreadsheets, compare baselines, hunt for conflicts, write integration plans. AcquireKit automates discover-assess-plan.

## The Five Modules
1. **Discovery** — Read-only scan of acquired account, produces complete Environment Inventory
2. **Security Posture Assessment** — Compares inventory against parent baseline, produces Posture Scorecard
3. **Conflict Detection** — Identifies CIDR overlaps, naming collisions, IAM contradictions, produces Conflict Report
4. **Merge Plan Generation** — Uses Claude on Bedrock to synthesize findings into a phased integration roadmap
5. **Integration Tracker** — Monitors remediation progress via Config and CloudTrail signals

## Phase Sequencing
- **Phase 1** — Modules 1 (Discovery) and 3 (Conflict Detection)
- **Phase 2** — Modules 2 (Security Posture) and 4 (Merge Plan)
- **Phase 3** — Module 5 (Integration Tracker) and packaging for reuse

## Core Principles
1. **READ-ONLY** — Never modify anything in any account. Explicit Deny policies in IAM. This is non-negotiable.
2. **MODULAR** — Each module works independently. Customers can adopt individual modules.
3. **DEFENSIVE** — Handle missing permissions gracefully. Never crash on a single resource failure — log and continue.
4. **CUSTOMER-SAFE** — All data stays in the customer's account. Only assessment outputs leave the account boundary.
5. **ACTIONABLE** — Every finding includes a severity rating AND a recommended resolution.

## Success Criteria
- Reduce assessment time from weeks to hours (75-90% reduction hypothesis)
- Adoption by teams running real M&A account integrations
- Detect known conflicts correctly against fixture data
- Customer architects validate merge plans as useful and accurate

## Non-Goals (Phase 1)
- Does NOT execute any changes
- Does NOT handle non-AWS clouds (Azure, GCP)
- Does NOT replace professional services advisory (complements it)
- Does NOT require customer to install software beyond a CloudFormation IAM role
