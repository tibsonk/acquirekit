# Landing-zone readiness

Account 123456789012 against organization o-exampleorg1. Control Tower: enabled.

**Suggested target OU:** Create `Root/Acquisitions`. No onboarding OU found. Create 'Acquisitions' under the root with a restrictive SCP, enrol the account there, then move it to its workload OU.

| Severity | ID | Finding | Resolution |
|---|---|---|---|
| HIGH | LZ-CT-001 | Existing AWS Config recorder blocks Control Tower enrolment | Export the Config history you need, then stop and delete the recorder and delivery channel in each governed Region before you enrol. |
| HIGH | LZ-CT-005 | Account uses Regions Control Tower does not govern | Add the Regions to the landing zone, or move the resources. |
| HIGH | LZ-REGION-p-regions01 | SCP region restriction blocks Regions the account uses | Migrate the resources to an allowed Region, or place the account in an OU whose SCPs allow those Regions. |
| HIGH | LZ-ROOT-001 | Root user has access keys | Delete the root access keys after confirming nothing uses them (check the access key last-used data). |
| HIGH | LZ-SCP-lambda | SCP would deny a service the account uses: lambda | Pick another target OU, ask the platform team to allow the service for this OU, or plan to retire the resources before the move. |
| MEDIUM | LZ-RCP-001 | Resource control policies apply to the target OU | Review acquired resource policies and cross-account access against these RCPs before the move. Test with the IAM policy simulator. |
| MEDIUM | LZ-SEC-GuardDuty | GuardDuty is managed by another administrator account | Disassociate the account from the old GuardDuty administrator, then let the parent's delegated administrator enrol it. |
| LOW | LZ-CT-002 | Account-level CloudTrail trails duplicate the landing zone trail | Keep the trails until the central log archive is confirmed, then delete them. |
| INFO | LZ-CT-006 | Control Tower controls apply to the target OU | Review them with the account owners before the move. |
| INFO | LZ-ORG-003 | Acquired account is standalone | Invite the account from the parent management account, then place it in 'Root/Acquisitions'. |
