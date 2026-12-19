# Migration runbook: account 222222222222

Target OU: `Root/Acquisitions`. Parent organization: `o-exampleorg1`. Management account: `111111111111`. Control Tower: enabled.

AcquireKit wrote this runbook and never runs it. Every command is for a person to run, in the account named in the step, with credentials for that account. Read each step, run its commands, run its check, and stop if the check does not give the expected result. Steps marked **HARD TO UNDO** need a second pair of eyes.

Commands use shell variables such as `$TARGET_OU_ID`. A step that sets a variable says so under "Sets". A variable lives only in the shell where it was set, so it is lost when you change account or open a new shell. Each step lists, under "New shell or account?", read-only lookup commands that set again the variables it uses. Run them first in that case. Never re-run a step that creates something just to get its variable back.

## Set before you start

- `EXCEPTION_POLICY_ID`: Id of the exception SCP you decided on in P01 (p-xxxxxxxx). Needed only if you chose an exception.
- `ACQUIRED_EMAIL`: E-mail address of the acquired account. P07-01 prints it. Paste it before you run P07-02 or P07-03 in another account.
- `EXTERNAL_ID_FILE`: Path to the file that holds the ExternalId of AcquireKitReadOnlyRole. Needed only for the AcquireKit re-check.

## Overview

| Phase | Steps | Hard to undo | Minutes |
|---|---|---|---|
| P00 Pre-flight checks | 5 | 0 | 42 |
| P01 Fix blockers in the acquired account | 8 | 2 | 120 |
| P03 Invite from the management account | 4 | 0 | 65 |
| P04 Accept the invitation | 1 | 1 | 5 |
| P05 Move to the target OU | 1 | 0 | 5 |
| P06 Enroll in Control Tower | 1 | 1 | 60 |
| P07 Apply the security baseline | 3 | 0 | 31 |
| P08 Network join | 18 | 2 | 645 |
| P09 Identity cutover | 7 | 0 | 132 |
| P10 Verify and clean up | 9 | 4 | 105 |
| P11 Rollback | 26 | 5 | 850 |

## P00: Pre-flight checks

Confirm who you are, what state both accounts are in, and keep evidence.

### P00-01 Confirm you are signed in to the acquired account

- **Severity:** INFO. **About:** 2 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Every later command assumes the right account. A wrong account is the most common mistake.

```bash
aws sts get-caller-identity
aws organizations describe-organization --query 'Organization.[Id,MasterAccountId]' --output text
```

Check:

```bash
test "$(aws sts get-caller-identity --query Account --output text)" = "222222222222" && echo OK-account
```

Expect: Prints OK-account. The second command prints an organization id and its management account if the account is already a member, or fails with AWSOrganizationsNotInUseException if it is standalone.

Rollback: Read-only. Nothing to undo.

### P00-02 Confirm you are signed in to the management account

- **Severity:** INFO. **About:** 2 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Invitations, OU changes and moves are made from the management account.

```bash
aws sts get-caller-identity
aws organizations describe-organization --query 'Organization.[Id,FeatureSet,MasterAccountId]' --output text
```

Check:

```bash
test "$(aws organizations describe-organization --query Organization.MasterAccountId --output text)" = "111111111111" && test "$(aws organizations describe-organization --query Organization.FeatureSet --output text)" = "ALL" && echo OK-management
```

Expect: Prints OK-management. The feature set must be ALL for SCPs and Control Tower.

Rollback: Read-only. Nothing to undo.

### P00-03 Save a copy of the acquired account's IAM setup

- **Severity:** INFO. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** This is the restore point for roles, users and policies if identity work has to be undone.
- **Depends on:** P00-01

```bash
aws iam get-account-authorization-details --output json > acquired-222222222222-iam-backup.json
aws organizations list-accounts --output json > acquired-222222222222-old-org-accounts.json 2>/dev/null || true
```

Check:

```bash
test -s acquired-222222222222-iam-backup.json && echo OK-backup
```

Expect: Prints OK-backup. Keep the file with the change record.

Rollback: Delete the local files. No AWS change was made.

### P00-04 Check the Control Tower landing zone is healthy

- **Severity:** INFO. **About:** 3 min.
- **Run as:** management-account-admin in management account (`111111111111`), Region `us-east-1`.
- **Why:** Enrolment fails on a drifted landing zone. Version 3.3, latest available 3.3.
- **Depends on:** P00-02

```bash
aws controltower get-landing-zone --landing-zone-identifier arn:aws:controltower:us-east-1:111111111111:landingzone/EXAMPLE0000000000 --region us-east-1 --query 'landingZone.[status,driftStatus.status,version]' --output text
```

Check:

```bash
test "$(aws controltower get-landing-zone --landing-zone-identifier arn:aws:controltower:us-east-1:111111111111:landingzone/EXAMPLE0000000000 --region us-east-1 --query 'landingZone.driftStatus.status' --output text)" = "IN_SYNC" && echo OK-in-sync
```

Expect: Prints OK-in-sync.

Rollback: Read-only. Nothing to undo.

### P00-05 Agree billing, support plan and credits with finance

- **Severity:** INFO. **About:** 30 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** After the move, charges go to the management account. The account's own payment method, credits, Savings Plans and reserved capacity change owner or sharing.
- **Depends on:** P00-01, P00-02, P00-03

Console: Billing and Cost Management > Payment preferences (acquired account), then Billing > Billing preferences > Sharing preferences (management account)

Check. Expect: Console: finance has confirmed in the change ticket who pays and whether credits and commitments are shared.

Rollback: Decision only. Nothing to undo.

## P01: Fix blockers in the acquired account

Remove what stops the account from joining or being enrolled.

### P01-01 Enable MFA on the root user

- **Severity:** HIGH. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (sign in as the root user) (`222222222222`).
- **Why:** Every account in a governed organization needs root MFA.
- **Depends on:** P00-01, P00-02
- **Resolves:** LZ-ROOT-002

Console: Sign in as the root user > account menu > Security credentials > Multi-factor authentication (MFA) > Assign MFA device

Check:

```bash
test "$(aws iam get-account-summary --query SummaryMap.AccountMFAEnabled --output text)" = "1" && echo OK-root-mfa
```

Expect: Prints OK-root-mfa.

Rollback: Remove the MFA device in the same console page only if the device is lost. Keep MFA on otherwise.

### P01-02 Deactivate the root access keys

- **Severity:** HIGH. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (sign in as the root user) (`222222222222`).
- **Why:** Root access keys are a standing risk and landing-zone guardrails expect none. Deactivate first, so you can switch a key back on if something breaks. P10 deletes them.
- **Depends on:** P00-01, P00-02
- **Resolves:** LZ-ROOT-001

Console: Sign in as the root user > Security credentials > Access keys > Actions > Deactivate

Check. Expect: Console: every root access key shows the status Inactive.

Rollback: Console: Security credentials > Access keys > Actions > Activate.

### P01-03 Decide: SCP 'ApprovedRegionsOnly' region restricted

- **Severity:** HIGH. **About:** 30 min.
- **Run as:** platform-team in management account (`111111111111`).
- **Why:** API calls in these Regions are denied after the move. Denied: eu-west-1, sa-east-1. Affects 1 x AWS::EC2::Instance. Options: choose another target OU, attach an exception SCP to the target OU (aws organizations create-policy, then attach-policy), or retire the resources.
- **Depends on:** P00-01, P00-02
- **Resolves:** p-regions01

```bash
aws organizations describe-policy --policy-id p-regions01 --query 'Policy.Content' --output text
aws organizations list-targets-for-policy --policy-id p-regions01 --query 'Targets[].[Name,Type]' --output text
```

Check:

```bash
aws organizations list-targets-for-policy --policy-id p-regions01 --query 'Targets[].Name' --output text
```

Expect: Lists where the policy is attached. Record your decision in the ticket (another OU, an exception SCP that P03 attaches, or retiring the resources).

Rollback: Decision only. If you attached an exception SCP, detach it with aws organizations detach-policy.

### P01-04 Decide: SCP 'DenyRedshiftAndIamUsers' service denied

- **Severity:** HIGH. **About:** 30 min.
- **Run as:** platform-team in management account (`111111111111`).
- **Why:** All API calls to these services are denied. Running resources may keep running, but nobody can manage them. Denied: redshift. Affects 1 x AWS::Redshift::Cluster. Options: choose another target OU, attach an exception SCP to the target OU (aws organizations create-policy, then attach-policy), or retire the resources.
- **Depends on:** P00-01, P00-02
- **Resolves:** p-nowarehouse

```bash
aws organizations describe-policy --policy-id p-nowarehouse --query 'Policy.Content' --output text
aws organizations list-targets-for-policy --policy-id p-nowarehouse --query 'Targets[].[Name,Type]' --output text
```

Check:

```bash
aws organizations list-targets-for-policy --policy-id p-nowarehouse --query 'Targets[].Name' --output text
```

Expect: Lists where the policy is attached. Record your decision in the ticket (another OU, an exception SCP that P03 attaches, or retiring the resources).

Rollback: Decision only. If you attached an exception SCP, detach it with aws organizations detach-policy.

### P01-05 Save the AWS Config recorder settings

- **Severity:** HIGH. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** The recorder is deleted in the next step. These files let you recreate it. Check that the IAM role named in RoleARN of each saved recorder still exists, or the restore fails.
- **Depends on:** P00-01, P00-02
- **Resolves:** LZ-CT-001

```bash
aws configservice describe-configuration-recorders --region us-east-1 --output json --query '{ConfigurationRecorder: ConfigurationRecorders[0]}' > config-recorder-us-east-1.json && aws configservice describe-delivery-channels --region us-east-1 --output json --query '{DeliveryChannel: DeliveryChannels[0]}' > config-channel-us-east-1.json
```

Check:

```bash
test -s config-recorder-us-east-1.json && test -s config-channel-us-east-1.json && echo OK-us-east-1
```

Expect: Prints one OK line per Region.

Rollback: Delete the local files.

### P01-06 Delete the existing AWS Config recorders and delivery channels (HARD TO UNDO)

- **Severity:** HIGH. **About:** 15 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Control Tower cannot enrol an account that already has a Config recorder or delivery channel in a governed Region.
- **Depends on:** P01-05
- **Why it is hard to undo:** Deleting a recorder stops configuration history; the saved files recreate it but the gap stays.
- **Resolves:** LZ-CT-001

```bash
aws configservice stop-configuration-recorder --configuration-recorder-name default --region us-east-1
aws configservice delete-delivery-channel --region us-east-1 --delivery-channel-name "$(aws configservice describe-delivery-channels --region us-east-1 --query 'DeliveryChannels[0].name' --output text)"
aws configservice delete-configuration-recorder --configuration-recorder-name default --region us-east-1
```

Check:

```bash
test "$(aws configservice describe-configuration-recorders --region us-east-1 --query 'length(ConfigurationRecorders)' --output text)" = "0" && test "$(aws configservice describe-delivery-channels --region us-east-1 --query 'length(DeliveryChannels)' --output text)" = "0" && echo OK-us-east-1
```

Expect: Prints one OK line per Region.

Rollback: Recreates the recorder and delivery channel from the saved files. Config history already delivered to S3 is not touched. After Control Tower enrolment, first remove the Control Tower recorder (see the rollback of P06-01), or Config allows only one recorder.

```bash
aws configservice put-configuration-recorder --cli-input-json file://config-recorder-us-east-1.json --region us-east-1
aws configservice put-delivery-channel --cli-input-json file://config-channel-us-east-1.json --region us-east-1
aws configservice start-configuration-recorder --configuration-recorder-name default --region us-east-1
```

### P01-07 Leave the old GuardDuty administrator (HARD TO UNDO)

- **Severity:** MEDIUM. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** The account is a GuardDuty member of another administrator. The parent's delegated administrator must enrol it.
- **Depends on:** P00-01, P00-02
- **Why it is hard to undo:** Re-joining needs an invitation from the old GuardDuty administrator.
- **Resolves:** LZ-SEC-GuardDuty

```bash
aws guardduty disassociate-from-administrator-account --detector-id $(aws guardduty list-detectors --region eu-west-1 --query 'DetectorIds[0]' --output text) --region eu-west-1
```

Check:

```bash
aws guardduty get-administrator-account --detector-id $(aws guardduty list-detectors --region eu-west-1 --query 'DetectorIds[0]' --output text) --region eu-west-1 --query 'Administrator.AccountId' --output text
```

Expect: Each command prints None, or fails because the account has no administrator.

Rollback: The old GuardDuty administrator must invite the account again.

### P01-08 Create the AWSControlTowerExecution role

- **Severity:** INFO. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Control Tower assumes this role to enrol an existing account. It must exist before enrolment.
- **Depends on:** P00-01, P00-02

```bash
aws iam create-role --role-name AWSControlTowerExecution --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:root"},"Action":"sts:AssumeRole"}]}'
aws iam attach-role-policy --role-name AWSControlTowerExecution --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

Check:

```bash
aws iam get-role --role-name AWSControlTowerExecution --query Role.Arn --output text
```

Expect: Prints arn:aws:iam::222222222222:role/AWSControlTowerExecution.

Rollback: Do this only before enrolment, or after the account is unmanaged. Control Tower keeps using the role while the account is enrolled.

```bash
aws iam detach-role-policy --role-name AWSControlTowerExecution --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-role --role-name AWSControlTowerExecution
```

## P03: Invite from the management account

Prepare the target OU and send the invitation.

### P03-01 Create the OU Root/Acquisitions

- **Severity:** MEDIUM. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** No onboarding OU found. Create 'Acquisitions' under the root with a restrictive SCP, enrol the account there, then move it to its workload OU. AcquireKit does not write an SCP for the new OU. Write and attach one yourself if you want the account restricted while it is remediated (aws organizations create-policy, attach-policy).
- **Depends on:** P01-01, P01-02, P01-03, P01-04, P01-05, P01-06, P01-07, P01-08, P00-05
- **Sets:** `$TARGET_OU_ID`

```bash
export TARGET_OU_ID=$(aws organizations create-organizational-unit --parent-id r-ex01 --name Acquisitions --query OrganizationalUnit.Id --output text)
```

Check:

```bash
aws organizations describe-organizational-unit --organizational-unit-id $TARGET_OU_ID --query OrganizationalUnit.Name --output text
```

Expect: Prints Acquisitions.

Rollback: Works only while the OU is empty and not registered in Control Tower. Delete inner OUs first if you created several.

```bash
aws organizations delete-organizational-unit --organizational-unit-id $TARGET_OU_ID
```

### P03-02 Register Root/Acquisitions in Control Tower

- **Severity:** INFO. **About:** 45 min.
- **Run as:** management-account-admin in management account (`111111111111`), Region `us-east-1`.
- **Why:** Control Tower only enrols accounts that are in a registered OU.
- **Depends on:** P03-01

Console: AWS Control Tower > Organization > select 'Root/Acquisitions' > Actions > Register OU

New shell or account? First set the variables again:

```bash
export TARGET_OU_ID=$(aws organizations list-organizational-units-for-parent --parent-id r-ex01 --query "OrganizationalUnits[?Name=='Acquisitions'].Id | [0]" --output text)
```

Check:

```bash
aws controltower list-enabled-baselines --region us-east-1 --query "enabledBaselines[?contains(targetIdentifier, '$TARGET_OU_ID')].statusSummary.status" --output text
```

Expect: Prints SUCCEEDED.

Rollback: Console: AWS Control Tower > Organization > 'Root/Acquisitions' > Actions > Deregister OU. Wait until it finishes before you delete the OU.

### P03-03 Attach the exception SCP to the target OU (only if you chose one in P01)

- **Severity:** MEDIUM. **About:** 10 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** The SCP decisions in P01 are made before the OU exists. If you chose an exception, attach it now, before the account moves in. Skip this step if you chose another OU or retirement.
- **Depends on:** P03-02

New shell or account? First set the variables again:

```bash
export EXCEPTION_POLICY_ID='<id of the exception SCP>'
export TARGET_OU_ID=$(aws organizations list-organizational-units-for-parent --parent-id r-ex01 --query "OrganizationalUnits[?Name=='Acquisitions'].Id | [0]" --output text)
```

```bash
aws organizations attach-policy --policy-id $EXCEPTION_POLICY_ID --target-id $TARGET_OU_ID
```

Check:

```bash
aws organizations list-policies-for-target --target-id $TARGET_OU_ID --filter SERVICE_CONTROL_POLICY --query 'Policies[].Id' --output text
```

Expect: The list includes the exception policy id.

Rollback: Detaches the exception again.

```bash
aws organizations detach-policy --policy-id $EXCEPTION_POLICY_ID --target-id $TARGET_OU_ID
```

### P03-04 Invite account 222222222222 to the organization

- **Severity:** INFO. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** A standalone account joins by accepting an invitation from the management account.
- **Depends on:** P03-03
- **Sets:** `$HANDSHAKE_ID`

```bash
export HANDSHAKE_ID=$(aws organizations invite-account-to-organization --target Id=222222222222,Type=ACCOUNT --notes 'AcquireKit migration' --query Handshake.Id --output text)
```

Check:

```bash
aws organizations describe-handshake --handshake-id $HANDSHAKE_ID --query Handshake.State --output text
```

Expect: Prints OPEN.

Rollback: Works only while the invitation is OPEN. After the account accepted it, use the rollback of P04-01.

```bash
aws organizations cancel-handshake --handshake-id $HANDSHAKE_ID
```

## P04: Accept the invitation

Join the parent organization.

### P04-01 Accept the invitation in the acquired account (HARD TO UNDO)

- **Severity:** MEDIUM. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** The account joins the parent organization when its administrator accepts.
- **Depends on:** P03-04
- **Why it is hard to undo:** Joining changes billing and applies the organization's policies. Leaving again needs a payment method and a support plan on the account.
- **Sets:** `$HANDSHAKE_ID`

```bash
export HANDSHAKE_ID=$(aws organizations list-handshakes-for-account --query "Handshakes[?State=='OPEN' && Action=='INVITE'].Id | [0]" --output text)
aws organizations accept-handshake --handshake-id $HANDSHAKE_ID
```

Check:

```bash
test "$(aws organizations describe-organization --query Organization.MasterAccountId --output text)" = "111111111111" && echo OK-joined
```

Expect: Prints OK-joined.

Rollback (run as management-account-admin in management account, `111111111111`): Run by the management account (111111111111). It fails for an account that is enrolled in Control Tower (unmanage it first) and the account needs a payment method and a support plan of its own. To join again, run the invitation step of P03 first (it creates a new invitation), then this step.

```bash
aws organizations remove-account-from-organization --account-id 222222222222
```

## P05: Move to the target OU

Place the account where the intended SCPs and controls apply.

### P05-01 Move the account to Root/Acquisitions

- **Severity:** MEDIUM. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** SCPs and controls on the target OU apply at once. Do this only after the SCP decisions in P01 are closed.
- **Depends on:** P04-01, P01-01, P01-02, P01-03, P01-04, P01-05, P01-06, P01-07, P01-08, P03-03

New shell or account? First set the variables again:

```bash
export TARGET_OU_ID=$(aws organizations list-organizational-units-for-parent --parent-id r-ex01 --query "OrganizationalUnits[?Name=='Acquisitions'].Id | [0]" --output text)
```

```bash
aws organizations move-account --account-id 222222222222 --source-parent-id r-ex01 --destination-parent-id $TARGET_OU_ID
```

Check:

```bash
test "$(aws organizations list-parents --child-id 222222222222 --query 'Parents[0].Id' --output text)" = "$TARGET_OU_ID" && echo OK-moved
```

Expect: Prints OK-moved.

Rollback: Moves the account back to the root. SCPs of the root apply again.

```bash
aws organizations move-account --account-id 222222222222 --source-parent-id $TARGET_OU_ID --destination-parent-id r-ex01
```

## P06: Enroll in Control Tower

Bring the account under the landing zone baseline.

### P06-01 Enroll the account in Control Tower (HARD TO UNDO)

- **Severity:** MEDIUM. **About:** 60 min.
- **Run as:** management-account-admin in management account (`111111111111`), Region `us-east-1`.
- **Why:** Enrolment deploys the baseline: CloudTrail, Config, roles and controls.
- **Depends on:** P05-01
- **Why it is hard to undo:** Enrolment creates baseline stacks, roles and a Config recorder. Unmanaging does not remove them.

Console: AWS Control Tower > Organization > select account 222222222222 > Actions > Enroll account

Check:

```bash
aws configservice describe-configuration-recorders --region us-east-1 --query "ConfigurationRecorders[?name=='aws-controltower-BaselineConfigRecorder'].name" --output text
```

Expect: Run this in the ACQUIRED account (the step itself runs in the management account). It prints aws-controltower-BaselineConfigRecorder. The Control Tower console shows the account as Enrolled.

Rollback (run as acquired-account-admin in acquired account, `222222222222`): First, in the management account: AWS Control Tower > Organization > select the account > Actions > Unmanage account when the console offers it. Otherwise terminate the account's provisioned product in AWS Service Catalog (Provisioned products, in the management account). Wait until it finishes. Then run the commands in the acquired account to remove the recorder Control Tower left behind (check the name first with describe-configuration-recorders), so that the old recorder can be restored. Baseline stacks and roles may remain: delete them by hand.

```bash
aws configservice stop-configuration-recorder --configuration-recorder-name aws-controltower-BaselineConfigRecorder --region us-east-1
aws configservice delete-delivery-channel --region us-east-1 --delivery-channel-name "$(aws configservice describe-delivery-channels --region us-east-1 --query 'DeliveryChannels[0].name' --output text)"
aws configservice delete-configuration-recorder --configuration-recorder-name aws-controltower-BaselineConfigRecorder --region us-east-1
```

## P07: Apply the security baseline

Enrol the account in the central security services.

### P07-01 Read the account's e-mail address

- **Severity:** INFO. **About:** 1 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** GuardDuty and Security Hub identify member accounts by id and e-mail. Copy the printed value if you run P07-02 in another shell or account.
- **Depends on:** P06-01

New shell or account? First set the variables again:

```bash
export ACQUIRED_EMAIL='<the e-mail printed by P07-01>'
```

```bash
export ACQUIRED_EMAIL=$(aws organizations describe-account --account-id 222222222222 --query Account.Email --output text)
echo $ACQUIRED_EMAIL
```

Check:

```bash
test -n "$ACQUIRED_EMAIL" && echo OK-email
```

Expect: Prints OK-email.

Rollback: Read-only. Nothing to undo.

### P07-02 Enrol the account in GuardDuty

- **Severity:** INFO. **About:** 15 min.
- **Run as:** security-admin in Audit account (`333333333333`).
- **Why:** Run in the GuardDuty delegated administrator account (Audit account). Regions: eu-west-1 us-east-1 us-east-2.
- **Depends on:** P07-01
- **Resolves:** LZ-SEC-GuardDuty

New shell or account? First set the variables again:

```bash
export ACQUIRED_EMAIL='<the e-mail printed by P07-01>'
```

```bash
for r in eu-west-1 us-east-1 us-east-2; do aws guardduty create-members --region $r --detector-id $(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text) --account-details AccountId=222222222222,Email=$ACQUIRED_EMAIL; done
```

Check:

```bash
for r in eu-west-1 us-east-1 us-east-2; do aws guardduty get-members --region $r --detector-id $(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text) --account-ids 222222222222 --query 'Members[0].RelationshipStatus' --output text; done
```

Expect: Every Region prints Enabled.

Rollback: Run in the same administrator account.

```bash
for r in eu-west-1 us-east-1 us-east-2; do aws guardduty disassociate-members --region $r --detector-id $(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text) --account-ids 222222222222; aws guardduty delete-members --region $r --detector-id $(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text) --account-ids 222222222222; done
```

### P07-03 Enrol the account in Security Hub

- **Severity:** INFO. **About:** 15 min.
- **Run as:** security-admin in Audit account (`333333333333`).
- **Why:** Run in the Security Hub delegated administrator account (Audit account). Regions: us-east-1 us-east-2.
- **Depends on:** P07-02
- **Resolves:** LZ-SEC-SecurityHub

New shell or account? First set the variables again:

```bash
export ACQUIRED_EMAIL='<the e-mail printed by P07-01>'
```

```bash
for r in us-east-1 us-east-2; do aws securityhub create-members --region $r --account-details AccountId=222222222222,Email=$ACQUIRED_EMAIL; done
```

Check:

```bash
for r in us-east-1 us-east-2; do aws securityhub get-members --region $r --account-ids 222222222222 --query 'Members[0].MemberStatus' --output text; done
```

Expect: Every Region prints Enabled.

Rollback: Run in the same administrator account.

```bash
for r in us-east-1 us-east-2; do aws securityhub disassociate-members --region $r --account-ids 222222222222; aws securityhub delete-members --region $r --account-ids 222222222222; done
```

## P08: Network join

Remove overlapping ranges and attach the VPCs to the shared network.

### P08-01 Find the shared transit gateway in each Region

- **Severity:** INFO. **About:** 10 min.
- **Run as:** network-admin in Network Hub account (`666666666666`).
- **Why:** Run in the Network Hub account. The transit gateway and its resource share are read, not created.
- **Depends on:** P05-01
- **Sets:** `$TGW_ID_EU_WEST_1`, `$TGW_SHARE_ARN_EU_WEST_1`, `$TGW_ID_US_EAST_1`, `$TGW_SHARE_ARN_US_EAST_1`

```bash
export TGW_ID_EU_WEST_1=$(aws ec2 describe-transit-gateways --region eu-west-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_SHARE_ARN_EU_WEST_1=$(aws ram list-resources --resource-owner SELF --resource-type ec2:TransitGateway --region eu-west-1 --query "resources[?contains(arn, '$TGW_ID_EU_WEST_1')].resourceShareArn | [0]" --output text)
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_SHARE_ARN_US_EAST_1=$(aws ram list-resources --resource-owner SELF --resource-type ec2:TransitGateway --region us-east-1 --query "resources[?contains(arn, '$TGW_ID_US_EAST_1')].resourceShareArn | [0]" --output text)
```

Check:

```bash
test -n "$TGW_ID_EU_WEST_1" && test "$TGW_ID_EU_WEST_1" != "None" && echo OK-TGW_ID_EU_WEST_1
test -n "$TGW_SHARE_ARN_EU_WEST_1" && test "$TGW_SHARE_ARN_EU_WEST_1" != "None" && echo OK-TGW_SHARE_ARN_EU_WEST_1
test -n "$TGW_ID_US_EAST_1" && test "$TGW_ID_US_EAST_1" != "None" && echo OK-TGW_ID_US_EAST_1
test -n "$TGW_SHARE_ARN_US_EAST_1" && test "$TGW_SHARE_ARN_US_EAST_1" != "None" && echo OK-TGW_SHARE_ARN_US_EAST_1
```

Expect: Every variable prints OK. If one prints nothing, the Region has no shared transit gateway: ask the network team to create one first.

Rollback: Read-only. Nothing to undo.

### P08-02 Build a replacement for vpc-0aaa0000000000001 on 10.1.0.0/16

- **Severity:** CRITICAL. **About:** 30 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** 10.0.0.0/16 overlaps 10.0.0.0/16 (us-east-1). This step creates the VPC and its subnets only (same layout, shifted into the free range). Route tables, gateways, endpoints, security groups and DHCP options must be rebuilt by hand to match the old VPC (EC2 console > Your VPCs > old VPC > Resource map) before workloads move.
- **Depends on:** P08-01
- **Resolves:** cidr:vpc-0aaa0000000000001
- **Sets:** `$NEW_VPC_1`, `$NEW_SUBNET_1_1`, `$NEW_SUBNET_1_2`

```bash
export NEW_VPC_1=$(aws ec2 create-vpc --cidr-block 10.1.0.0/16 --region us-east-1 --tag-specifications 'ResourceType=vpc,Tags=[{Key=Name,Value=readdressed-vpc-0aaa0000000000001}]' --query Vpc.VpcId --output text)
export NEW_SUBNET_1_1=$(aws ec2 create-subnet --vpc-id $NEW_VPC_1 --cidr-block 10.1.0.0/24 --availability-zone us-east-1a --region us-east-1 --query Subnet.SubnetId --output text)
export NEW_SUBNET_1_2=$(aws ec2 create-subnet --vpc-id $NEW_VPC_1 --cidr-block 10.1.1.0/24 --availability-zone us-east-1b --region us-east-1 --query Subnet.SubnetId --output text)
```

Check:

```bash
aws ec2 describe-vpcs --vpc-ids $NEW_VPC_1 --region us-east-1 --query 'Vpcs[0].CidrBlock' --output text
```

Expect: Prints 10.1.0.0/16.

Rollback: Safe while nothing runs in the new VPC and the attachment is deleted. First remove everything you built by hand in the new VPC (internet gateway, NAT gateway, endpoints, custom security groups and route tables), or delete-vpc fails with DependencyViolation.

```bash
for s in $NEW_SUBNET_1_1 $NEW_SUBNET_1_2; do aws ec2 delete-subnet --subnet-id $s --region us-east-1; done
aws ec2 delete-vpc --vpc-id $NEW_VPC_1 --region us-east-1
```

### P08-03 Share the transit gateway in us-east-1 with the account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `us-east-1`.
- **Why:** Run in the Network Hub account.
- **Depends on:** P08-02

New shell or account? First set the variables again:

```bash
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_SHARE_ARN_US_EAST_1=$(aws ram list-resources --resource-owner SELF --resource-type ec2:TransitGateway --region us-east-1 --query "resources[?contains(arn, '$TGW_ID_US_EAST_1')].resourceShareArn | [0]" --output text)
```

```bash
aws ram associate-resource-share --resource-share-arn $TGW_SHARE_ARN_US_EAST_1 --principals 222222222222 --region us-east-1
```

Check:

```bash
aws ram get-resource-share-associations --association-type PRINCIPAL --principal 222222222222 --resource-share-arns $TGW_SHARE_ARN_US_EAST_1 --region us-east-1 --query 'resourceShareAssociations[].status' --output text
```

Expect: Prints ASSOCIATED.

Rollback: Run in the same network account. Delete the attachments first.

```bash
aws ram disassociate-resource-share --resource-share-arn $TGW_SHARE_ARN_US_EAST_1 --principals 222222222222 --region us-east-1
```

### P08-04 Confirm the transit gateway is visible in us-east-1

- **Severity:** INFO. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** The share can need an acceptance in the acquired account when RAM sharing with the organization is off.
- **Depends on:** P08-03

New shell or account? First set the variables again:

```bash
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
aws ec2 describe-transit-gateways --transit-gateway-ids $TGW_ID_US_EAST_1 --region us-east-1 --query 'TransitGateways[0].State' --output text
```

Check:

```bash
test "$(aws ec2 describe-transit-gateways --transit-gateway-ids $TGW_ID_US_EAST_1 --region us-east-1 --query 'TransitGateways[0].State' --output text)" = "available" && echo OK-visible
```

Expect: Prints OK-visible. If the call fails, run aws ram get-resource-share-invitations and accept-resource-share-invitation in this account.

Rollback: Read-only. Nothing to undo.

### P08-05 Attach the new VPC to the transit gateway

- **Severity:** MEDIUM. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Attach one subnet per Availability Zone in us-east-1.
- **Depends on:** P08-04
- **Sets:** `$TGW_ATTACHMENT_1`

New shell or account? First set the variables again:

```bash
export NEW_VPC_1=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000001 --query 'Vpcs[0].VpcId' --output text)
export NEW_SUBNET_1_1=$(aws ec2 describe-subnets --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_1 Name=cidr-block,Values=10.1.0.0/24 --query 'Subnets[0].SubnetId' --output text)
export NEW_SUBNET_1_2=$(aws ec2 describe-subnets --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_1 Name=cidr-block,Values=10.1.1.0/24 --query 'Subnets[0].SubnetId' --output text)
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
export TGW_ATTACHMENT_1=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_US_EAST_1 --vpc-id $NEW_VPC_1 --subnet-ids $NEW_SUBNET_1_1 $NEW_SUBNET_1_2 --region us-east-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

Check:

```bash
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_1 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in pendingAcceptance|available) break;; esac; sleep 15; done; echo "state: $s"
```

Expect: Prints state: pendingAcceptance (accept it in the next step) or state: available.

Rollback: Traffic over the attachment stops. Wait for the state deleted before you delete the subnets or the VPC.

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_1 --region us-east-1
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_1 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in deleted) break;; esac; sleep 15; done; echo "state: $s"
```

### P08-06 Accept the attachment in the network account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `us-east-1`.
- **Why:** Needed when the transit gateway does not accept attachments by itself. If your transit gateway does not use the default route table for association and propagation, also associate and propagate the attachment in the network account.
- **Depends on:** P08-05

New shell or account? First set the variables again:

```bash
export NEW_VPC_1='<the VPC id printed by the build step>'
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_ATTACHMENT_1=$(aws ec2 describe-transit-gateway-vpc-attachments --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_1 Name=transit-gateway-id,Values=$TGW_ID_US_EAST_1 --query 'TransitGatewayVpcAttachments[0].TransitGatewayAttachmentId' --output text)
```

```bash
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_1 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in pendingAcceptance|available|failed) break;; esac; sleep 15; done; echo "state: $s"; if [ "$s" = pendingAcceptance ]; then aws ec2 accept-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_1 --region us-east-1; fi
```

Check:

```bash
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_1 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in available|failed|rejected) break;; esac; sleep 15; done; echo "state: $s"
```

Expect: Prints state: available.

Rollback: Delete the attachment instead (rollback of the attach step). An available attachment cannot be rejected.

### P08-07 Route the parent ranges through the transit gateway for the new VPC

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Adds one route per parent range to every route table of the VPC. The network account must also route the VPC's range back (default route table propagation does this).
- **Depends on:** P08-06

New shell or account? First set the variables again:

```bash
export NEW_VPC_1=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000001 --query 'Vpcs[0].VpcId' --output text)
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_US_EAST_1 --region us-east-1; done; done
```

Check:

```bash
for dest in 10.0.0.0/16 10.16.0.0/16; do test "$(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query "length(RouteTables[].Routes[?DestinationCidrBlock=='$dest' && TransitGatewayId=='$TGW_ID_US_EAST_1'][])" --output text)" -gt 0 && echo OK-$dest || echo MISSING-$dest; done
```

Expect: Prints OK for every parent range and no MISSING line.

Rollback: Removes the routes again.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region us-east-1; done; done
```

### P08-08 Move the workloads from vpc-0aaa0000000000001 to the new VPC (HARD TO UNDO)

- **Severity:** CRITICAL. **About:** 240 min.
- **Run as:** application-owner in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Recreate or re-launch each workload in the new subnets (EC2, RDS, Lambda VPC configuration, endpoints, security groups). The new VPC is already attached and routed, so you can test connectivity to the parent first. Only the application owner knows the order.
- **Depends on:** P08-07
- **Why it is hard to undo:** Moving a database or stateful workload usually has a cut-over window that cannot be repeated cheaply.

Console: EC2 / RDS / Lambda consoles: move each resource that uses vpc-0aaa0000000000001 to the subnets of the new VPC

New shell or account? First set the variables again:

```bash
export NEW_VPC_1=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000001 --query 'Vpcs[0].VpcId' --output text)
```

Check:

```bash
test "$(aws ec2 describe-network-interfaces --filters Name=vpc-id,Values=vpc-0aaa0000000000001 --region us-east-1 --query 'length(NetworkInterfaces)' --output text)" = "0" && echo OK-old-vpc-empty
test "$(aws ec2 describe-network-interfaces --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query 'length(NetworkInterfaces)' --output text)" -gt 0 && echo OK-new-vpc-in-use
```

Expect: Prints OK-old-vpc-empty and OK-new-vpc-in-use. Then test a connection to a parent resource.

Rollback: Move the workloads back to the subnets of vpc-0aaa0000000000001. Keep the old VPC until the owners sign off. The new VPC can only be deleted when its interface count is 0.

### P08-09 Build a replacement for vpc-0aaa0000000000002 on 10.2.0.0/24

- **Severity:** CRITICAL. **About:** 30 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** 10.0.5.0/24 overlaps 10.0.0.0/16 (us-east-1). This step creates the VPC and its subnets only (same layout, shifted into the free range). Route tables, gateways, endpoints, security groups and DHCP options must be rebuilt by hand to match the old VPC (EC2 console > Your VPCs > old VPC > Resource map) before workloads move.
- **Depends on:** P08-08
- **Resolves:** cidr:vpc-0aaa0000000000002
- **Sets:** `$NEW_VPC_2`, `$NEW_SUBNET_2_1`

```bash
export NEW_VPC_2=$(aws ec2 create-vpc --cidr-block 10.2.0.0/24 --region us-east-1 --tag-specifications 'ResourceType=vpc,Tags=[{Key=Name,Value=readdressed-vpc-0aaa0000000000002}]' --query Vpc.VpcId --output text)
export NEW_SUBNET_2_1=$(aws ec2 create-subnet --vpc-id $NEW_VPC_2 --cidr-block 10.2.0.0/28 --availability-zone $(aws ec2 describe-availability-zones --region us-east-1 --query 'AvailabilityZones[0].ZoneName' --output text) --region us-east-1 --query Subnet.SubnetId --output text)
```

Check:

```bash
aws ec2 describe-vpcs --vpc-ids $NEW_VPC_2 --region us-east-1 --query 'Vpcs[0].CidrBlock' --output text
```

Expect: Prints 10.2.0.0/24.

Rollback: Safe while nothing runs in the new VPC and the attachment is deleted. First remove everything you built by hand in the new VPC (internet gateway, NAT gateway, endpoints, custom security groups and route tables), or delete-vpc fails with DependencyViolation.

```bash
for s in $NEW_SUBNET_2_1; do aws ec2 delete-subnet --subnet-id $s --region us-east-1; done
aws ec2 delete-vpc --vpc-id $NEW_VPC_2 --region us-east-1
```

### P08-10 Attach the new VPC to the transit gateway

- **Severity:** MEDIUM. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Attach one subnet per Availability Zone in us-east-1.
- **Depends on:** P08-09
- **Sets:** `$TGW_ATTACHMENT_2`

New shell or account? First set the variables again:

```bash
export NEW_VPC_2=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000002 --query 'Vpcs[0].VpcId' --output text)
export NEW_SUBNET_2_1=$(aws ec2 describe-subnets --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_2 Name=cidr-block,Values=10.2.0.0/28 --query 'Subnets[0].SubnetId' --output text)
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
export TGW_ATTACHMENT_2=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_US_EAST_1 --vpc-id $NEW_VPC_2 --subnet-ids $NEW_SUBNET_2_1 --region us-east-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

Check:

```bash
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_2 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in pendingAcceptance|available) break;; esac; sleep 15; done; echo "state: $s"
```

Expect: Prints state: pendingAcceptance (accept it in the next step) or state: available.

Rollback: Traffic over the attachment stops. Wait for the state deleted before you delete the subnets or the VPC.

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_2 --region us-east-1
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_2 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in deleted) break;; esac; sleep 15; done; echo "state: $s"
```

### P08-11 Accept the attachment in the network account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `us-east-1`.
- **Why:** Needed when the transit gateway does not accept attachments by itself. If your transit gateway does not use the default route table for association and propagation, also associate and propagate the attachment in the network account.
- **Depends on:** P08-10

New shell or account? First set the variables again:

```bash
export NEW_VPC_2='<the VPC id printed by the build step>'
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_ATTACHMENT_2=$(aws ec2 describe-transit-gateway-vpc-attachments --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_2 Name=transit-gateway-id,Values=$TGW_ID_US_EAST_1 --query 'TransitGatewayVpcAttachments[0].TransitGatewayAttachmentId' --output text)
```

```bash
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_2 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in pendingAcceptance|available|failed) break;; esac; sleep 15; done; echo "state: $s"; if [ "$s" = pendingAcceptance ]; then aws ec2 accept-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_2 --region us-east-1; fi
```

Check:

```bash
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_2 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in available|failed|rejected) break;; esac; sleep 15; done; echo "state: $s"
```

Expect: Prints state: available.

Rollback: Delete the attachment instead (rollback of the attach step). An available attachment cannot be rejected.

### P08-12 Route the parent ranges through the transit gateway for the new VPC

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Adds one route per parent range to every route table of the VPC. The network account must also route the VPC's range back (default route table propagation does this).
- **Depends on:** P08-11

New shell or account? First set the variables again:

```bash
export NEW_VPC_2=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000002 --query 'Vpcs[0].VpcId' --output text)
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_US_EAST_1 --region us-east-1; done; done
```

Check:

```bash
for dest in 10.0.0.0/16 10.16.0.0/16; do test "$(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query "length(RouteTables[].Routes[?DestinationCidrBlock=='$dest' && TransitGatewayId=='$TGW_ID_US_EAST_1'][])" --output text)" -gt 0 && echo OK-$dest || echo MISSING-$dest; done
```

Expect: Prints OK for every parent range and no MISSING line.

Rollback: Removes the routes again.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region us-east-1; done; done
```

### P08-13 Move the workloads from vpc-0aaa0000000000002 to the new VPC (HARD TO UNDO)

- **Severity:** CRITICAL. **About:** 240 min.
- **Run as:** application-owner in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Recreate or re-launch each workload in the new subnets (EC2, RDS, Lambda VPC configuration, endpoints, security groups). The new VPC is already attached and routed, so you can test connectivity to the parent first. Only the application owner knows the order.
- **Depends on:** P08-12
- **Why it is hard to undo:** Moving a database or stateful workload usually has a cut-over window that cannot be repeated cheaply.

Console: EC2 / RDS / Lambda consoles: move each resource that uses vpc-0aaa0000000000002 to the subnets of the new VPC

New shell or account? First set the variables again:

```bash
export NEW_VPC_2=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000002 --query 'Vpcs[0].VpcId' --output text)
```

Check:

```bash
test "$(aws ec2 describe-network-interfaces --filters Name=vpc-id,Values=vpc-0aaa0000000000002 --region us-east-1 --query 'length(NetworkInterfaces)' --output text)" = "0" && echo OK-old-vpc-empty
test "$(aws ec2 describe-network-interfaces --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query 'length(NetworkInterfaces)' --output text)" -gt 0 && echo OK-new-vpc-in-use
```

Expect: Prints OK-old-vpc-empty and OK-new-vpc-in-use. Then test a connection to a parent resource.

Rollback: Move the workloads back to the subnets of vpc-0aaa0000000000002. Keep the old VPC until the owners sign off. The new VPC can only be deleted when its interface count is 0.

### P08-14 Share the transit gateway in eu-west-1 with the account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `eu-west-1`.
- **Why:** Run in the Network Hub account.
- **Depends on:** P08-13

New shell or account? First set the variables again:

```bash
export TGW_ID_EU_WEST_1=$(aws ec2 describe-transit-gateways --region eu-west-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_SHARE_ARN_EU_WEST_1=$(aws ram list-resources --resource-owner SELF --resource-type ec2:TransitGateway --region eu-west-1 --query "resources[?contains(arn, '$TGW_ID_EU_WEST_1')].resourceShareArn | [0]" --output text)
```

```bash
aws ram associate-resource-share --resource-share-arn $TGW_SHARE_ARN_EU_WEST_1 --principals 222222222222 --region eu-west-1
```

Check:

```bash
aws ram get-resource-share-associations --association-type PRINCIPAL --principal 222222222222 --resource-share-arns $TGW_SHARE_ARN_EU_WEST_1 --region eu-west-1 --query 'resourceShareAssociations[].status' --output text
```

Expect: Prints ASSOCIATED.

Rollback: Run in the same network account. Delete the attachments first.

```bash
aws ram disassociate-resource-share --resource-share-arn $TGW_SHARE_ARN_EU_WEST_1 --principals 222222222222 --region eu-west-1
```

### P08-15 Confirm the transit gateway is visible in eu-west-1

- **Severity:** INFO. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `eu-west-1`.
- **Why:** The share can need an acceptance in the acquired account when RAM sharing with the organization is off.
- **Depends on:** P08-14

New shell or account? First set the variables again:

```bash
export TGW_ID_EU_WEST_1=$(aws ec2 describe-transit-gateways --region eu-west-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
aws ec2 describe-transit-gateways --transit-gateway-ids $TGW_ID_EU_WEST_1 --region eu-west-1 --query 'TransitGateways[0].State' --output text
```

Check:

```bash
test "$(aws ec2 describe-transit-gateways --transit-gateway-ids $TGW_ID_EU_WEST_1 --region eu-west-1 --query 'TransitGateways[0].State' --output text)" = "available" && echo OK-visible
```

Expect: Prints OK-visible. If the call fails, run aws ram get-resource-share-invitations and accept-resource-share-invitation in this account.

Rollback: Read-only. Nothing to undo.

### P08-16 Attach vpc-0aaa0000000000003 to the transit gateway

- **Severity:** MEDIUM. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `eu-west-1`.
- **Why:** Attach one subnet per Availability Zone in eu-west-1.
- **Depends on:** P08-15
- **Sets:** `$TGW_ATTACHMENT_3`

New shell or account? First set the variables again:

```bash
export TGW_ID_EU_WEST_1=$(aws ec2 describe-transit-gateways --region eu-west-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
export TGW_ATTACHMENT_3=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_EU_WEST_1 --vpc-id vpc-0aaa0000000000003 --subnet-ids subnet-0aaa000000000003a --region eu-west-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

Check:

```bash
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_3 --region eu-west-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in pendingAcceptance|available) break;; esac; sleep 15; done; echo "state: $s"
```

Expect: Prints state: pendingAcceptance (accept it in the next step) or state: available.

Rollback: Traffic over the attachment stops. Wait for the state deleted before you delete the subnets or the VPC.

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_3 --region eu-west-1
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_3 --region eu-west-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in deleted) break;; esac; sleep 15; done; echo "state: $s"
```

### P08-17 Accept the attachment in the network account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `eu-west-1`.
- **Why:** Needed when the transit gateway does not accept attachments by itself. If your transit gateway does not use the default route table for association and propagation, also associate and propagate the attachment in the network account.
- **Depends on:** P08-16

New shell or account? First set the variables again:

```bash
export TGW_ID_EU_WEST_1=$(aws ec2 describe-transit-gateways --region eu-west-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_ATTACHMENT_3=$(aws ec2 describe-transit-gateway-vpc-attachments --region eu-west-1 --filters Name=vpc-id,Values=vpc-0aaa0000000000003 Name=transit-gateway-id,Values=$TGW_ID_EU_WEST_1 --query 'TransitGatewayVpcAttachments[0].TransitGatewayAttachmentId' --output text)
```

```bash
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_3 --region eu-west-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in pendingAcceptance|available|failed) break;; esac; sleep 15; done; echo "state: $s"; if [ "$s" = pendingAcceptance ]; then aws ec2 accept-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_3 --region eu-west-1; fi
```

Check:

```bash
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_3 --region eu-west-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in available|failed|rejected) break;; esac; sleep 15; done; echo "state: $s"
```

Expect: Prints state: available.

Rollback: Delete the attachment instead (rollback of the attach step). An available attachment cannot be rejected.

### P08-18 Route the parent ranges through the transit gateway for vpc-0aaa0000000000003

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `eu-west-1`.
- **Why:** Adds one route per parent range to every route table of the VPC. The network account must also route the VPC's range back (default route table propagation does this).
- **Depends on:** P08-17

New shell or account? First set the variables again:

```bash
export TGW_ID_EU_WEST_1=$(aws ec2 describe-transit-gateways --region eu-west-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_EU_WEST_1 --region eu-west-1; done; done
```

Check:

```bash
for dest in 10.0.0.0/16 10.16.0.0/16; do test "$(aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query "length(RouteTables[].Routes[?DestinationCidrBlock=='$dest' && TransitGatewayId=='$TGW_ID_EU_WEST_1'][])" --output text)" -gt 0 && echo OK-$dest || echo MISSING-$dest; done
```

Expect: Prints OK for every parent range and no MISSING line.

Rollback: Removes the routes again.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region eu-west-1; done; done
```

## P09: Identity cutover

Give people access through IAM Identity Center.

### P09-01 List the IAM users and access keys

- **Severity:** MEDIUM. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Discovery does not list IAM users. You need this list to create their Identity Center accounts.
- **Depends on:** P05-01

```bash
aws iam list-users --query 'Users[].[UserName,CreateDate,PasswordLastUsed]' --output table > acquired-222222222222-iam-users.txt
for u in $(aws iam list-users --query 'Users[].UserName' --output text); do aws iam list-access-keys --user-name $u --query 'AccessKeyMetadata[].[UserName,AccessKeyId,Status]' --output text; done >> acquired-222222222222-iam-users.txt
```

Check:

```bash
test -s acquired-222222222222-iam-users.txt && echo OK-users || echo NO-USERS-FOUND
```

Expect: Prints OK-users, or NO-USERS-FOUND when the account has none.

Rollback: Read-only. Delete the local file.

### P09-02 Read the IAM Identity Center instance

- **Severity:** INFO. **About:** 2 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Run in the Management account. Identity Center lives in one Region: us-east-1 unless your team chose another.
- **Depends on:** P09-01
- **Sets:** `$SSO_INSTANCE_ARN`, `$IDENTITY_STORE_ID`

```bash
export SSO_INSTANCE_ARN=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].InstanceArn' --output text)
export IDENTITY_STORE_ID=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].IdentityStoreId' --output text)
```

Check:

```bash
test -n "$SSO_INSTANCE_ARN" && test "$SSO_INSTANCE_ARN" != "None" && echo OK-instance
```

Expect: Prints OK-instance. If it fails, IAM Identity Center is not enabled in this Region.

Rollback: Read-only. Nothing to undo.

### P09-03 Permission set AdministratorAccess and group Acq-222222222222-AdministratorAccess for account 222222222222

- **Severity:** HIGH. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Replaces the role(s) Admin. Inline policies are not copied: recreate them in the permission set. The assignment is created in the background; the check shows when it is done.
- **Depends on:** P09-02
- **Resolves:** identity:AdministratorAccess
- **Sets:** `$PS_ARN_1`, `$GROUP_ID_1`

New shell or account? First set the variables again:

```bash
export IDENTITY_STORE_ID=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].IdentityStoreId' --output text)
export SSO_INSTANCE_ARN=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].InstanceArn' --output text)
```

```bash
export PS_ARN_1=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="AdministratorAccess" {print $2}')
[ -n "$PS_ARN_1" ] || export PS_ARN_1=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name AdministratorAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_1 --managed-policy-arn arn:aws:iam::aws:policy/AdministratorAccess --region us-east-1 || true
export GROUP_ID_1=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-AdministratorAccess"}}' --query GroupId --output text 2>/dev/null || aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-AdministratorAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_1 --principal-type GROUP --principal-id $GROUP_ID_1 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_1 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
aws sso-admin list-managed-policies-in-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_1 --region us-east-1 --query 'AttachedManagedPolicies[].Name' --output text
```

Expect: The first prints the group id (wait a minute and repeat if empty). The second lists the managed policies of the permission set.

Rollback: Removes the assignment (in the background), then the new group. The permission set stays: other accounts may use it.

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_1 --principal-type GROUP --principal-id $GROUP_ID_1 --region us-east-1
sleep 60; aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_1 --region us-east-1
```

### P09-04 Permission set PowerUserAccess and group Acq-222222222222-PowerUserAccess for account 222222222222

- **Severity:** MEDIUM. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Replaces the role(s) CorpSamlOps. Inline policies are not copied: recreate them in the permission set. The assignment is created in the background; the check shows when it is done.
- **Depends on:** P09-03
- **Resolves:** identity:PowerUserAccess
- **Sets:** `$PS_ARN_2`, `$GROUP_ID_2`

New shell or account? First set the variables again:

```bash
export IDENTITY_STORE_ID=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].IdentityStoreId' --output text)
export SSO_INSTANCE_ARN=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].InstanceArn' --output text)
```

```bash
export PS_ARN_2=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="PowerUserAccess" {print $2}')
[ -n "$PS_ARN_2" ] || export PS_ARN_2=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name PowerUserAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_2 --managed-policy-arn arn:aws:iam::aws:policy/PowerUserAccess --region us-east-1 || true
export GROUP_ID_2=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-PowerUserAccess"}}' --query GroupId --output text 2>/dev/null || aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-PowerUserAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_2 --principal-type GROUP --principal-id $GROUP_ID_2 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_2 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
aws sso-admin list-managed-policies-in-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_2 --region us-east-1 --query 'AttachedManagedPolicies[].Name' --output text
```

Expect: The first prints the group id (wait a minute and repeat if empty). The second lists the managed policies of the permission set.

Rollback: Removes the assignment (in the background), then the new group. The permission set stays: other accounts may use it.

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_2 --principal-type GROUP --principal-id $GROUP_ID_2 --region us-east-1
sleep 60; aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_2 --region us-east-1
```

### P09-05 Permission set ReadOnlyAccess and group Acq-222222222222-ReadOnlyAccess for account 222222222222

- **Severity:** MEDIUM. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Replaces the role(s) ReadOnlyDev. Inline policies are not copied: recreate them in the permission set. The assignment is created in the background; the check shows when it is done.
- **Depends on:** P09-04
- **Resolves:** identity:ReadOnlyAccess
- **Sets:** `$PS_ARN_3`, `$GROUP_ID_3`

New shell or account? First set the variables again:

```bash
export IDENTITY_STORE_ID=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].IdentityStoreId' --output text)
export SSO_INSTANCE_ARN=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].InstanceArn' --output text)
```

```bash
export PS_ARN_3=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="ReadOnlyAccess" {print $2}')
[ -n "$PS_ARN_3" ] || export PS_ARN_3=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name ReadOnlyAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_3 --managed-policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess --region us-east-1 || true
export GROUP_ID_3=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-ReadOnlyAccess"}}' --query GroupId --output text 2>/dev/null || aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-ReadOnlyAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_3 --principal-type GROUP --principal-id $GROUP_ID_3 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_3 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
aws sso-admin list-managed-policies-in-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_3 --region us-east-1 --query 'AttachedManagedPolicies[].Name' --output text
```

Expect: The first prints the group id (wait a minute and repeat if empty). The second lists the managed policies of the permission set.

Rollback: Removes the assignment (in the background), then the new group. The permission set stays: other accounts may use it.

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_3 --principal-type GROUP --principal-id $GROUP_ID_3 --region us-east-1
sleep 60; aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_3 --region us-east-1
```

### P09-06 Add people to the new groups

- **Severity:** MEDIUM. **About:** 60 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** A group with no member gives nobody access. Create the users in IAM Identity Center (or let your identity provider sync them with SCIM) from the list in P09-01, and add them to the groups. Sign in once as each kind of user and open the account.
- **Depends on:** P09-05

Console: IAM Identity Center > Groups > select a group > Add users to group (or the identity provider's provisioning)

New shell or account? First set the variables again:

```bash
export IDENTITY_STORE_ID=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].IdentityStoreId' --output text)
export GROUP_ID_1=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-AdministratorAccess"}}' --query GroupId --output text)
export GROUP_ID_2=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-PowerUserAccess"}}' --query GroupId --output text)
export GROUP_ID_3=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-ReadOnlyAccess"}}' --query GroupId --output text)
```

Check:

```bash
aws identitystore list-group-memberships --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_1 --region us-east-1 --query 'length(GroupMemberships)' --output text
aws identitystore list-group-memberships --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_2 --region us-east-1 --query 'length(GroupMemberships)' --output text
aws identitystore list-group-memberships --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_3 --region us-east-1 --query 'length(GroupMemberships)' --output text
```

Expect: Every group prints a number above 0. Then each person can sign in at the AWS access portal and open the account.

Rollback: Remove the users from the groups. The IAM users stay until P10.

### P09-07 Review the outside trust of role PartnerAccess

- **Severity:** MEDIUM. **About:** 15 min.
- **Run as:** security-admin in acquired account (`222222222222`).
- **Why:** Trusts 444444444444, which is outside the parent organization. Save the trust policy first, decide, then change it.
- **Depends on:** P09-06
- **Resolves:** identity:PartnerAccess

```bash
aws iam get-role --role-name PartnerAccess --query Role.AssumeRolePolicyDocument --output json > trust-PartnerAccess.original.json
cat trust-PartnerAccess.original.json
```

Check:

```bash
aws iam get-role --role-name PartnerAccess --query 'Role.AssumeRolePolicyDocument.Statement[].[Principal,Condition]' --output json
```

Expect: Shows an aws:PrincipalOrgID or sts:ExternalId condition, or the role is deleted. If you removed the trust, the principal is gone from the output of the first command. To change it: aws iam update-assume-role-policy --role-name NAME --policy-document file://new-trust.json.

Rollback: Restores the saved trust policy (only needed if you changed it).

```bash
aws iam update-assume-role-policy --role-name PartnerAccess --policy-document file://trust-PartnerAccess.original.json
```

## P10: Verify and clean up

Prove the result and remove what is no longer needed.

### P10-01 Verify the account is active in the target OU

- **Severity:** INFO. **About:** 2 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Proves the move and the membership.
- **Depends on:** P05-01

New shell or account? First set the variables again:

```bash
export TARGET_OU_ID=$(aws organizations list-organizational-units-for-parent --parent-id r-ex01 --query "OrganizationalUnits[?Name=='Acquisitions'].Id | [0]" --output text)
```

```bash
aws organizations describe-account --account-id 222222222222 --query 'Account.[State,JoinedMethod]' --output text
aws organizations list-parents --child-id 222222222222 --query 'Parents[0].Id' --output text
```

Check:

```bash
test "$(aws organizations describe-account --account-id 222222222222 --query Account.State --output text)" = "ACTIVE" && test "$(aws organizations list-parents --child-id 222222222222 --query 'Parents[0].Id' --output text)" = "$TARGET_OU_ID" && echo OK-placed
```

Expect: Prints OK-placed.

Rollback: Read-only. Nothing to undo.

### P10-02 Verify with AcquireKit again

- **Severity:** INFO. **About:** 15 min.
- **Run as:** platform-team in operator workstation (`111111111111`).
- **Why:** Read the organization and the account again, then run the landing-zone check once more. Run from the workstation where you ran AcquireKit before, in the folder that holds inventory.json. The organization read needs management-account credentials and the account read needs the operator role of the parent account.
- **Depends on:** P10-01

New shell or account? First set the variables again:

```bash
export TARGET_OU_ID=$(aws organizations list-organizational-units-for-parent --parent-id r-ex01 --query "OrganizationalUnits[?Name=='Acquisitions'].Id | [0]" --output text)
```

```bash
acquirekit landing-zone collect-org --output-dir verify
acquirekit landing-zone collect-account --target-account 222222222222 --role-arn arn:aws:iam::222222222222:role/AcquireKitReadOnlyRole --external-id-file $EXTERNAL_ID_FILE --inventory inventory.json --output-dir verify
acquirekit landing-zone check --inventory inventory.json --org-snapshot verify/organization_snapshot.json --account-state verify/account_state.json --target-ou $TARGET_OU_ID --output-dir verify
```

Check:

```bash
grep -oE '"severity": *"(CRITICAL|HIGH)"' verify/landing_zone_report.json | wc -l
```

Expect: Prints 0 for CRITICAL and HIGH findings, or a number you can explain and accept.

Rollback: Read-only. Delete the verify folder.

### P10-03 Verify the security administrator

- **Severity:** INFO. **About:** 3 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** GuardDuty in the home Region must report the delegated administrator.
- **Depends on:** P10-01, P07-01, P07-02, P07-03

```bash
aws guardduty get-administrator-account --detector-id $(aws guardduty list-detectors --region us-east-1 --query 'DetectorIds[0]' --output text) --region us-east-1 --query 'Administrator.AccountId' --output text
```

Check:

```bash
test "$(aws guardduty get-administrator-account --detector-id $(aws guardduty list-detectors --region us-east-1 --query 'DetectorIds[0]' --output text) --region us-east-1 --query 'Administrator.AccountId' --output text)" = "333333333333" && echo OK-admin
```

Expect: Prints OK-admin.

Rollback: Read-only. Nothing to undo.

### P10-04 Delete the unused default VPCs (HARD TO UNDO)

- **Severity:** LOW. **About:** 20 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Default VPCs in 2 Region(s) are not attached to the shared network. A VPC that still has network interfaces is skipped and reported.
- **Depends on:** P10-01
- **Why it is hard to undo:** A deleted default VPC comes back with new ids. Resources that pointed to the old ids are not restored.
- **Resolves:** LZ-VPC-001

```bash
if [ "$(aws ec2 describe-network-interfaces --filters Name=vpc-id,Values=vpc-0def0000000000002 --region eu-west-1 --query 'length(NetworkInterfaces)' --output text)" = "0" ]; then for s in $(aws ec2 describe-subnets --filters Name=vpc-id,Values=vpc-0def0000000000002 --region eu-west-1 --query 'Subnets[].SubnetId' --output text); do aws ec2 delete-subnet --subnet-id $s --region eu-west-1; done; for g in $(aws ec2 describe-internet-gateways --filters Name=attachment.vpc-id,Values=vpc-0def0000000000002 --region eu-west-1 --query 'InternetGateways[].InternetGatewayId' --output text); do aws ec2 detach-internet-gateway --internet-gateway-id $g --vpc-id vpc-0def0000000000002 --region eu-west-1 && aws ec2 delete-internet-gateway --internet-gateway-id $g --region eu-west-1; done; aws ec2 delete-vpc --vpc-id vpc-0def0000000000002 --region eu-west-1; else echo "SKIPPED vpc-0def0000000000002: network interfaces exist"; fi
if [ "$(aws ec2 describe-network-interfaces --filters Name=vpc-id,Values=vpc-0def0000000000001 --region us-east-1 --query 'length(NetworkInterfaces)' --output text)" = "0" ]; then for s in $(aws ec2 describe-subnets --filters Name=vpc-id,Values=vpc-0def0000000000001 --region us-east-1 --query 'Subnets[].SubnetId' --output text); do aws ec2 delete-subnet --subnet-id $s --region us-east-1; done; for g in $(aws ec2 describe-internet-gateways --filters Name=attachment.vpc-id,Values=vpc-0def0000000000001 --region us-east-1 --query 'InternetGateways[].InternetGatewayId' --output text); do aws ec2 detach-internet-gateway --internet-gateway-id $g --vpc-id vpc-0def0000000000001 --region us-east-1 && aws ec2 delete-internet-gateway --internet-gateway-id $g --region us-east-1; done; aws ec2 delete-vpc --vpc-id vpc-0def0000000000001 --region us-east-1; else echo "SKIPPED vpc-0def0000000000001: network interfaces exist"; fi
```

Check:

```bash
for r in eu-west-1 us-east-1; do aws ec2 describe-vpcs --region $r --filters Name=is-default,Values=true --query 'length(Vpcs)' --output text; done
```

Expect: Every Region prints 0 (a Region you skipped prints 1).

Rollback: Creates new default VPCs (new ids, same default ranges). Anything that referenced the old ids stays broken.

```bash
for r in eu-west-1 us-east-1; do aws ec2 create-default-vpc --region $r; done
```

### P10-05 Save the settings of the duplicate CloudTrail trails

- **Severity:** LOW. **About:** 15 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** You need them to recreate a trail. Also confirm the central log archive receives this account's events first.
- **Depends on:** P10-01
- **Resolves:** LZ-CT-002

```bash
aws cloudtrail get-trail --name legacy-trail --region us-east-1 --output json --query 'Trail.{Name:Name,S3BucketName:S3BucketName,S3KeyPrefix:S3KeyPrefix,IncludeGlobalServiceEvents:IncludeGlobalServiceEvents,IsMultiRegionTrail:IsMultiRegionTrail,EnableLogFileValidation:LogFileValidationEnabled,KmsKeyId:KmsKeyId}' > trail-legacy-trail.json && aws cloudtrail get-event-selectors --trail-name legacy-trail --region us-east-1 --output json --query '{TrailName:TrailARN,EventSelectors:EventSelectors}' > trail-legacy-trail-selectors.json
```

Check:

```bash
test -s trail-legacy-trail.json && echo OK-legacy-trail
```

Expect: Prints one OK line per trail. Then check in the log archive account that events of this account arrive (S3 prefix of the organization trail).

Rollback: Delete the local files.

### P10-06 Delete the duplicate account-level CloudTrail trails (HARD TO UNDO)

- **Severity:** LOW. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Control Tower's organization trail now records the same events.
- **Depends on:** P10-05
- **Why it is hard to undo:** A deleted trail stops delivering to its bucket until you recreate it.
- **Resolves:** LZ-CT-002

```bash
aws cloudtrail delete-trail --name legacy-trail --region us-east-1
```

Check:

```bash
aws cloudtrail get-trail --name legacy-trail --region us-east-1 2>&1 | grep -q TrailNotFoundException && echo OK-deleted || echo NOT-CONFIRMED
```

Expect: Prints OK-deleted for every trail.

Rollback: Recreates each trail from the saved files. If the CLI rejects a null field, delete that line from the file first. Logs already delivered stay in the bucket. The bucket policy and tags are not saved: check them.

```bash
aws cloudtrail create-trail --cli-input-json file://trail-legacy-trail.json --region us-east-1
aws cloudtrail put-event-selectors --cli-input-json file://trail-legacy-trail-selectors.json --region us-east-1
aws cloudtrail start-logging --name legacy-trail --region us-east-1
```

### P10-07 Delete the root access keys (HARD TO UNDO)

- **Severity:** HIGH. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (sign in as the root user) (`222222222222`).
- **Why:** Delete the keys that P01 deactivated, after a week without anything breaking.
- **Depends on:** P10-01
- **Why it is hard to undo:** A deleted access key cannot be restored.
- **Resolves:** LZ-ROOT-001

Console: Sign in as the root user > Security credentials > Access keys > Actions > Delete

Check:

```bash
test "$(aws iam get-account-summary --query SummaryMap.AccountAccessKeysPresent --output text)" = "0" && echo OK-no-root-keys
```

Expect: Prints OK-no-root-keys.

Rollback: A deleted key cannot be restored. Create a new key only if you must.

### P10-08 Remove the AcquireKit read-only role

- **Severity:** INFO. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** The assessment is over. Remove the access you gave it. Do this after the verification above.
- **Depends on:** P10-01, P10-02

```bash
aws cloudformation delete-stack --stack-name AcquireKitReadOnlyRole --region us-east-1
aws cloudformation wait stack-delete-complete --stack-name AcquireKitReadOnlyRole --region us-east-1
```

Check:

```bash
aws iam get-role --role-name AcquireKitReadOnlyRole 2>&1 | grep -q NoSuchEntity && echo OK-removed || echo NOT-CONFIRMED
```

Expect: Prints OK-removed. Use the Region where you created the stack if it was not us-east-1.

Rollback: Deploy the customer template (acquirekit/iam/acquired_role.yaml) again.

### P10-09 Retire the old IAM users and human roles (HARD TO UNDO)

- **Severity:** MEDIUM. **About:** 30 min.
- **Run as:** identity-admin in acquired account (`222222222222`).
- **Why:** After two weeks of working Identity Center sign-ins, delete what P09 replaced.
- **Depends on:** P10-08, P09-06
- **Why it is hard to undo:** Deleted users lose passwords and access-key secrets for good.

Console: IAM > Users and IAM > Roles in account 222222222222: delete the users listed in acquired-222222222222-iam-users.txt and the roles mapped in P09

Check:

```bash
aws iam list-users --query 'length(Users)' --output text
```

Expect: Prints 0 (or only service users you decided to keep).

Rollback: Recreate users and roles from acquired-222222222222-iam-backup.json (step P00-03). Passwords and access-key secrets cannot be restored.

## P11: Rollback

Undo the changes in reverse order if the migration must stop.

### P11-01 Undo P09-07: Review the outside trust of role PartnerAccess

- **Severity:** INFO. **About:** 15 min.
- **Run as:** security-admin in acquired account (`222222222222`).
- **Why:** Only if the migration must stop. Restores the saved trust policy (only needed if you changed it).
- **Depends on:** P10-09

```bash
aws iam update-assume-role-policy --role-name PartnerAccess --policy-document file://trust-PartnerAccess.original.json
```

Check:

```bash
aws iam get-role --role-name PartnerAccess --query Role.AssumeRolePolicyDocument --output json
```

Expect: The check shows the earlier state.

Rollback: Run P09-07 again.

```bash
aws iam get-role --role-name PartnerAccess --query Role.AssumeRolePolicyDocument --output json > trust-PartnerAccess.original.json
cat trust-PartnerAccess.original.json
```

### P11-02 Undo P09-05: Permission set ReadOnlyAccess and group Acq-222222222222-ReadOnlyAccess for account 222222222222

- **Severity:** INFO. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Removes the assignment (in the background), then the new group. The permission set stays: other accounts may use it.
- **Depends on:** P11-01

New shell or account? First set the variables again:

```bash
export IDENTITY_STORE_ID=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].IdentityStoreId' --output text)
export GROUP_ID_3=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-ReadOnlyAccess"}}' --query GroupId --output text)
export SSO_INSTANCE_ARN=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].InstanceArn' --output text)
export PS_ARN_3=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="ReadOnlyAccess" {print $2}')
```

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_3 --principal-type GROUP --principal-id $GROUP_ID_3 --region us-east-1
sleep 60; aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_3 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_3 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P09-05 again.

```bash
export PS_ARN_3=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="ReadOnlyAccess" {print $2}')
[ -n "$PS_ARN_3" ] || export PS_ARN_3=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name ReadOnlyAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_3 --managed-policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess --region us-east-1 || true
export GROUP_ID_3=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-ReadOnlyAccess"}}' --query GroupId --output text 2>/dev/null || aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-ReadOnlyAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_3 --principal-type GROUP --principal-id $GROUP_ID_3 --region us-east-1
```

### P11-03 Undo P09-04: Permission set PowerUserAccess and group Acq-222222222222-PowerUserAccess for account 222222222222

- **Severity:** INFO. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Removes the assignment (in the background), then the new group. The permission set stays: other accounts may use it.
- **Depends on:** P11-02

New shell or account? First set the variables again:

```bash
export IDENTITY_STORE_ID=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].IdentityStoreId' --output text)
export GROUP_ID_2=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-PowerUserAccess"}}' --query GroupId --output text)
export SSO_INSTANCE_ARN=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].InstanceArn' --output text)
export PS_ARN_2=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="PowerUserAccess" {print $2}')
```

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_2 --principal-type GROUP --principal-id $GROUP_ID_2 --region us-east-1
sleep 60; aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_2 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_2 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P09-04 again.

```bash
export PS_ARN_2=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="PowerUserAccess" {print $2}')
[ -n "$PS_ARN_2" ] || export PS_ARN_2=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name PowerUserAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_2 --managed-policy-arn arn:aws:iam::aws:policy/PowerUserAccess --region us-east-1 || true
export GROUP_ID_2=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-PowerUserAccess"}}' --query GroupId --output text 2>/dev/null || aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-PowerUserAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_2 --principal-type GROUP --principal-id $GROUP_ID_2 --region us-east-1
```

### P11-04 Undo P09-03: Permission set AdministratorAccess and group Acq-222222222222-AdministratorAccess for account 222222222222

- **Severity:** INFO. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Removes the assignment (in the background), then the new group. The permission set stays: other accounts may use it.
- **Depends on:** P11-03

New shell or account? First set the variables again:

```bash
export IDENTITY_STORE_ID=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].IdentityStoreId' --output text)
export GROUP_ID_1=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-AdministratorAccess"}}' --query GroupId --output text)
export SSO_INSTANCE_ARN=$(aws sso-admin list-instances --region us-east-1 --query 'Instances[0].InstanceArn' --output text)
export PS_ARN_1=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="AdministratorAccess" {print $2}')
```

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_1 --principal-type GROUP --principal-id $GROUP_ID_1 --region us-east-1
sleep 60; aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_1 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_1 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P09-03 again.

```bash
export PS_ARN_1=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="AdministratorAccess" {print $2}')
[ -n "$PS_ARN_1" ] || export PS_ARN_1=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name AdministratorAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_1 --managed-policy-arn arn:aws:iam::aws:policy/AdministratorAccess --region us-east-1 || true
export GROUP_ID_1=$(aws identitystore get-group-id --identity-store-id $IDENTITY_STORE_ID --region us-east-1 --alternate-identifier '{"UniqueAttribute":{"AttributePath":"displayName","AttributeValue":"Acq-222222222222-AdministratorAccess"}}' --query GroupId --output text 2>/dev/null || aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-AdministratorAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_1 --principal-type GROUP --principal-id $GROUP_ID_1 --region us-east-1
```

### P11-05 Undo P08-18: Route the parent ranges through the transit gateway for vpc-0aaa0000000000003

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `eu-west-1`.
- **Why:** Only if the migration must stop. Removes the routes again.
- **Depends on:** P11-04

New shell or account? First set the variables again:

```bash
export TGW_ID_EU_WEST_1=$(aws ec2 describe-transit-gateways --region eu-west-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region eu-west-1; done; done
```

Check:

```bash
aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query "length(RouteTables[].Routes[?TransitGatewayId=='$TGW_ID_EU_WEST_1'][])" --output text
```

Expect: The check shows the earlier state.

Rollback: Run P08-18 again.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_EU_WEST_1 --region eu-west-1; done; done
```

### P11-06 Undo P08-16: Attach vpc-0aaa0000000000003 to the transit gateway

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `eu-west-1`.
- **Why:** Only if the migration must stop. Traffic over the attachment stops. Wait for the state deleted before you delete the subnets or the VPC.
- **Depends on:** P11-05

New shell or account? First set the variables again:

```bash
export TGW_ID_EU_WEST_1=$(aws ec2 describe-transit-gateways --region eu-west-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_ATTACHMENT_3=$(aws ec2 describe-transit-gateway-vpc-attachments --region eu-west-1 --filters Name=vpc-id,Values=vpc-0aaa0000000000003 Name=transit-gateway-id,Values=$TGW_ID_EU_WEST_1 --query 'TransitGatewayVpcAttachments[0].TransitGatewayAttachmentId' --output text)
```

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_3 --region eu-west-1
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_3 --region eu-west-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in deleted) break;; esac; sleep 15; done; echo "state: $s"
```

Check:

```bash
aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_3 --region eu-west-1 --query 'TransitGatewayVpcAttachments[0].State' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P08-16 again.

```bash
export TGW_ATTACHMENT_3=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_EU_WEST_1 --vpc-id vpc-0aaa0000000000003 --subnet-ids subnet-0aaa000000000003a --region eu-west-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

### P11-07 Undo P08-14: Share the transit gateway in eu-west-1 with the account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `eu-west-1`.
- **Why:** Only if the migration must stop. Run in the same network account. Delete the attachments first.
- **Depends on:** P11-06

New shell or account? First set the variables again:

```bash
export TGW_ID_EU_WEST_1=$(aws ec2 describe-transit-gateways --region eu-west-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_SHARE_ARN_EU_WEST_1=$(aws ram list-resources --resource-owner SELF --resource-type ec2:TransitGateway --region eu-west-1 --query "resources[?contains(arn, '$TGW_ID_EU_WEST_1')].resourceShareArn | [0]" --output text)
```

```bash
aws ram disassociate-resource-share --resource-share-arn $TGW_SHARE_ARN_EU_WEST_1 --principals 222222222222 --region eu-west-1
```

Check:

```bash
aws ram get-resource-share-associations --association-type PRINCIPAL --principal 222222222222 --resource-share-arns $TGW_SHARE_ARN_EU_WEST_1 --region eu-west-1 --query 'length(resourceShareAssociations[?status==`ASSOCIATED`])' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P08-14 again.

```bash
aws ram associate-resource-share --resource-share-arn $TGW_SHARE_ARN_EU_WEST_1 --principals 222222222222 --region eu-west-1
```

### P11-08 Undo P08-13: Move the workloads from vpc-0aaa0000000000002 to the new VPC (HARD TO UNDO)

- **Severity:** INFO. **About:** 240 min.
- **Run as:** application-owner in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Move the workloads back to the subnets of vpc-0aaa0000000000002. Keep the old VPC until the owners sign off. The new VPC can only be deleted when its interface count is 0.
- **Depends on:** P11-07
- **Why it is hard to undo:** Going back does not restore the exact earlier state. Moving a database or stateful workload usually has a cut-over window that cannot be repeated cheaply.

Console: Move the workloads back to the subnets of vpc-0aaa0000000000002. Keep the old VPC until the owners sign off. The new VPC can only be deleted when its interface count is 0.

New shell or account? First set the variables again:

```bash
export NEW_VPC_2=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000002 --query 'Vpcs[0].VpcId' --output text)
```

Check:

```bash
aws ec2 describe-network-interfaces --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query 'length(NetworkInterfaces)' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P08-13 again.

### P11-09 Undo P08-12: Route the parent ranges through the transit gateway for the new VPC

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Removes the routes again.
- **Depends on:** P11-08

New shell or account? First set the variables again:

```bash
export NEW_VPC_2=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000002 --query 'Vpcs[0].VpcId' --output text)
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region us-east-1; done; done
```

Check:

```bash
aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query "length(RouteTables[].Routes[?TransitGatewayId=='$TGW_ID_US_EAST_1'][])" --output text
```

Expect: The check shows the earlier state.

Rollback: Run P08-12 again.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_US_EAST_1 --region us-east-1; done; done
```

### P11-10 Undo P08-10: Attach the new VPC to the transit gateway

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Traffic over the attachment stops. Wait for the state deleted before you delete the subnets or the VPC.
- **Depends on:** P11-09

New shell or account? First set the variables again:

```bash
export NEW_VPC_2=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000002 --query 'Vpcs[0].VpcId' --output text)
export NEW_SUBNET_2_1=$(aws ec2 describe-subnets --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_2 Name=cidr-block,Values=10.2.0.0/28 --query 'Subnets[0].SubnetId' --output text)
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_ATTACHMENT_2=$(aws ec2 describe-transit-gateway-vpc-attachments --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_2 Name=transit-gateway-id,Values=$TGW_ID_US_EAST_1 --query 'TransitGatewayVpcAttachments[0].TransitGatewayAttachmentId' --output text)
```

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_2 --region us-east-1
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_2 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in deleted) break;; esac; sleep 15; done; echo "state: $s"
```

Check:

```bash
aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_2 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P08-10 again.

```bash
export TGW_ATTACHMENT_2=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_US_EAST_1 --vpc-id $NEW_VPC_2 --subnet-ids $NEW_SUBNET_2_1 --region us-east-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

### P11-11 Undo P08-09: Build a replacement for vpc-0aaa0000000000002 on 10.2.0.0/24

- **Severity:** INFO. **About:** 30 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Safe while nothing runs in the new VPC and the attachment is deleted. First remove everything you built by hand in the new VPC (internet gateway, NAT gateway, endpoints, custom security groups and route tables), or delete-vpc fails with DependencyViolation.
- **Depends on:** P11-10

New shell or account? First set the variables again:

```bash
export NEW_VPC_2=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000002 --query 'Vpcs[0].VpcId' --output text)
export NEW_SUBNET_2_1=$(aws ec2 describe-subnets --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_2 Name=cidr-block,Values=10.2.0.0/28 --query 'Subnets[0].SubnetId' --output text)
```

```bash
for s in $NEW_SUBNET_2_1; do aws ec2 delete-subnet --subnet-id $s --region us-east-1; done
aws ec2 delete-vpc --vpc-id $NEW_VPC_2 --region us-east-1
```

Check:

```bash
aws ec2 describe-vpcs --vpc-ids $NEW_VPC_2 --region us-east-1 2>&1 | grep -q InvalidVpcID.NotFound && echo OK-deleted || echo NOT-CONFIRMED
```

Expect: The check shows the earlier state.

Rollback: Run P08-09 again.

```bash
export NEW_VPC_2=$(aws ec2 create-vpc --cidr-block 10.2.0.0/24 --region us-east-1 --tag-specifications 'ResourceType=vpc,Tags=[{Key=Name,Value=readdressed-vpc-0aaa0000000000002}]' --query Vpc.VpcId --output text)
export NEW_SUBNET_2_1=$(aws ec2 create-subnet --vpc-id $NEW_VPC_2 --cidr-block 10.2.0.0/28 --availability-zone $(aws ec2 describe-availability-zones --region us-east-1 --query 'AvailabilityZones[0].ZoneName' --output text) --region us-east-1 --query Subnet.SubnetId --output text)
```

### P11-12 Undo P08-08: Move the workloads from vpc-0aaa0000000000001 to the new VPC (HARD TO UNDO)

- **Severity:** INFO. **About:** 240 min.
- **Run as:** application-owner in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Move the workloads back to the subnets of vpc-0aaa0000000000001. Keep the old VPC until the owners sign off. The new VPC can only be deleted when its interface count is 0.
- **Depends on:** P11-11
- **Why it is hard to undo:** Going back does not restore the exact earlier state. Moving a database or stateful workload usually has a cut-over window that cannot be repeated cheaply.

Console: Move the workloads back to the subnets of vpc-0aaa0000000000001. Keep the old VPC until the owners sign off. The new VPC can only be deleted when its interface count is 0.

New shell or account? First set the variables again:

```bash
export NEW_VPC_1=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000001 --query 'Vpcs[0].VpcId' --output text)
```

Check:

```bash
aws ec2 describe-network-interfaces --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query 'length(NetworkInterfaces)' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P08-08 again.

### P11-13 Undo P08-07: Route the parent ranges through the transit gateway for the new VPC

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Removes the routes again.
- **Depends on:** P11-12

New shell or account? First set the variables again:

```bash
export NEW_VPC_1=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000001 --query 'Vpcs[0].VpcId' --output text)
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
```

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region us-east-1; done; done
```

Check:

```bash
aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query "length(RouteTables[].Routes[?TransitGatewayId=='$TGW_ID_US_EAST_1'][])" --output text
```

Expect: The check shows the earlier state.

Rollback: Run P08-07 again.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_US_EAST_1 --region us-east-1; done; done
```

### P11-14 Undo P08-05: Attach the new VPC to the transit gateway

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Traffic over the attachment stops. Wait for the state deleted before you delete the subnets or the VPC.
- **Depends on:** P11-13

New shell or account? First set the variables again:

```bash
export NEW_VPC_1=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000001 --query 'Vpcs[0].VpcId' --output text)
export NEW_SUBNET_1_1=$(aws ec2 describe-subnets --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_1 Name=cidr-block,Values=10.1.0.0/24 --query 'Subnets[0].SubnetId' --output text)
export NEW_SUBNET_1_2=$(aws ec2 describe-subnets --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_1 Name=cidr-block,Values=10.1.1.0/24 --query 'Subnets[0].SubnetId' --output text)
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_ATTACHMENT_1=$(aws ec2 describe-transit-gateway-vpc-attachments --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_1 Name=transit-gateway-id,Values=$TGW_ID_US_EAST_1 --query 'TransitGatewayVpcAttachments[0].TransitGatewayAttachmentId' --output text)
```

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_1 --region us-east-1
for i in $(seq 40); do s=$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_1 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text); case "$s" in deleted) break;; esac; sleep 15; done; echo "state: $s"
```

Check:

```bash
aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_1 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P08-05 again.

```bash
export TGW_ATTACHMENT_1=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_US_EAST_1 --vpc-id $NEW_VPC_1 --subnet-ids $NEW_SUBNET_1_1 $NEW_SUBNET_1_2 --region us-east-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

### P11-15 Undo P08-03: Share the transit gateway in us-east-1 with the account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Run in the same network account. Delete the attachments first.
- **Depends on:** P11-14

New shell or account? First set the variables again:

```bash
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_SHARE_ARN_US_EAST_1=$(aws ram list-resources --resource-owner SELF --resource-type ec2:TransitGateway --region us-east-1 --query "resources[?contains(arn, '$TGW_ID_US_EAST_1')].resourceShareArn | [0]" --output text)
```

```bash
aws ram disassociate-resource-share --resource-share-arn $TGW_SHARE_ARN_US_EAST_1 --principals 222222222222 --region us-east-1
```

Check:

```bash
aws ram get-resource-share-associations --association-type PRINCIPAL --principal 222222222222 --resource-share-arns $TGW_SHARE_ARN_US_EAST_1 --region us-east-1 --query 'length(resourceShareAssociations[?status==`ASSOCIATED`])' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P08-03 again.

```bash
aws ram associate-resource-share --resource-share-arn $TGW_SHARE_ARN_US_EAST_1 --principals 222222222222 --region us-east-1
```

### P11-16 Undo P08-02: Build a replacement for vpc-0aaa0000000000001 on 10.1.0.0/16

- **Severity:** INFO. **About:** 30 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Safe while nothing runs in the new VPC and the attachment is deleted. First remove everything you built by hand in the new VPC (internet gateway, NAT gateway, endpoints, custom security groups and route tables), or delete-vpc fails with DependencyViolation.
- **Depends on:** P11-15

New shell or account? First set the variables again:

```bash
export NEW_VPC_1=$(aws ec2 describe-vpcs --region us-east-1 --filters Name=tag:Name,Values=readdressed-vpc-0aaa0000000000001 --query 'Vpcs[0].VpcId' --output text)
export NEW_SUBNET_1_1=$(aws ec2 describe-subnets --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_1 Name=cidr-block,Values=10.1.0.0/24 --query 'Subnets[0].SubnetId' --output text)
export NEW_SUBNET_1_2=$(aws ec2 describe-subnets --region us-east-1 --filters Name=vpc-id,Values=$NEW_VPC_1 Name=cidr-block,Values=10.1.1.0/24 --query 'Subnets[0].SubnetId' --output text)
```

```bash
for s in $NEW_SUBNET_1_1 $NEW_SUBNET_1_2; do aws ec2 delete-subnet --subnet-id $s --region us-east-1; done
aws ec2 delete-vpc --vpc-id $NEW_VPC_1 --region us-east-1
```

Check:

```bash
aws ec2 describe-vpcs --vpc-ids $NEW_VPC_1 --region us-east-1 2>&1 | grep -q InvalidVpcID.NotFound && echo OK-deleted || echo NOT-CONFIRMED
```

Expect: The check shows the earlier state.

Rollback: Run P08-02 again.

```bash
export NEW_VPC_1=$(aws ec2 create-vpc --cidr-block 10.1.0.0/16 --region us-east-1 --tag-specifications 'ResourceType=vpc,Tags=[{Key=Name,Value=readdressed-vpc-0aaa0000000000001}]' --query Vpc.VpcId --output text)
export NEW_SUBNET_1_1=$(aws ec2 create-subnet --vpc-id $NEW_VPC_1 --cidr-block 10.1.0.0/24 --availability-zone us-east-1a --region us-east-1 --query Subnet.SubnetId --output text)
export NEW_SUBNET_1_2=$(aws ec2 create-subnet --vpc-id $NEW_VPC_1 --cidr-block 10.1.1.0/24 --availability-zone us-east-1b --region us-east-1 --query Subnet.SubnetId --output text)
```

### P11-17 Undo P07-03: Enrol the account in Security Hub

- **Severity:** INFO. **About:** 15 min.
- **Run as:** security-admin in Audit account (`333333333333`).
- **Why:** Only if the migration must stop. Run in the same administrator account.
- **Depends on:** P11-16

New shell or account? First set the variables again:

```bash
export ACQUIRED_EMAIL='<the e-mail printed by P07-01>'
```

```bash
for r in us-east-1 us-east-2; do aws securityhub disassociate-members --region $r --account-ids 222222222222; aws securityhub delete-members --region $r --account-ids 222222222222; done
```

Check:

```bash
for r in us-east-1 us-east-2; do aws securityhub get-members --region $r --account-ids 222222222222 --query 'Members[0].MemberStatus' --output text; done
```

Expect: The check of P07-03 no longer passes: it fails or shows the old value.

Rollback: Run P07-03 again.

```bash
for r in us-east-1 us-east-2; do aws securityhub create-members --region $r --account-details AccountId=222222222222,Email=$ACQUIRED_EMAIL; done
```

### P11-18 Undo P07-02: Enrol the account in GuardDuty

- **Severity:** INFO. **About:** 15 min.
- **Run as:** security-admin in Audit account (`333333333333`).
- **Why:** Only if the migration must stop. Run in the same administrator account.
- **Depends on:** P11-17

New shell or account? First set the variables again:

```bash
export ACQUIRED_EMAIL='<the e-mail printed by P07-01>'
```

```bash
for r in eu-west-1 us-east-1 us-east-2; do aws guardduty disassociate-members --region $r --detector-id $(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text) --account-ids 222222222222; aws guardduty delete-members --region $r --detector-id $(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text) --account-ids 222222222222; done
```

Check:

```bash
for r in eu-west-1 us-east-1 us-east-2; do aws guardduty get-members --region $r --detector-id $(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text) --account-ids 222222222222 --query 'Members[0].RelationshipStatus' --output text; done
```

Expect: The check of P07-02 no longer passes: it fails or shows the old value.

Rollback: Run P07-02 again.

```bash
for r in eu-west-1 us-east-1 us-east-2; do aws guardduty create-members --region $r --detector-id $(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text) --account-details AccountId=222222222222,Email=$ACQUIRED_EMAIL; done
```

### P11-19 Undo P06-01: Enroll the account in Control Tower (HARD TO UNDO)

- **Severity:** INFO. **About:** 60 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. First, in the management account: AWS Control Tower > Organization > select the account > Actions > Unmanage account when the console offers it. Otherwise terminate the account's provisioned product in AWS Service Catalog (Provisioned products, in the management account). Wait until it finishes. Then run the commands in the acquired account to remove the recorder Control Tower left behind (check the name first with describe-configuration-recorders), so that the old recorder can be restored. Baseline stacks and roles may remain: delete them by hand.
- **Depends on:** P11-18
- **Why it is hard to undo:** Going back does not restore the exact earlier state. Enrolment creates baseline stacks, roles and a Config recorder. Unmanaging does not remove them.

```bash
aws configservice stop-configuration-recorder --configuration-recorder-name aws-controltower-BaselineConfigRecorder --region us-east-1
aws configservice delete-delivery-channel --region us-east-1 --delivery-channel-name "$(aws configservice describe-delivery-channels --region us-east-1 --query 'DeliveryChannels[0].name' --output text)"
aws configservice delete-configuration-recorder --configuration-recorder-name aws-controltower-BaselineConfigRecorder --region us-east-1
```

Check:

```bash
aws configservice describe-configuration-recorders --region us-east-1 --query 'ConfigurationRecorders[].name' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P06-01 again.

### P11-20 Undo P05-01: Move the account to Root/Acquisitions

- **Severity:** INFO. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Only if the migration must stop. Moves the account back to the root. SCPs of the root apply again.
- **Depends on:** P11-19

New shell or account? First set the variables again:

```bash
export TARGET_OU_ID=$(aws organizations list-organizational-units-for-parent --parent-id r-ex01 --query "OrganizationalUnits[?Name=='Acquisitions'].Id | [0]" --output text)
```

```bash
aws organizations move-account --account-id 222222222222 --source-parent-id $TARGET_OU_ID --destination-parent-id r-ex01
```

Check:

```bash
test "$(aws organizations list-parents --child-id 222222222222 --query 'Parents[0].Id' --output text)" = "r-ex01" && echo OK-at-root
```

Expect: The check shows the earlier state.

Rollback: Run P05-01 again.

```bash
aws organizations move-account --account-id 222222222222 --source-parent-id r-ex01 --destination-parent-id $TARGET_OU_ID
```

### P11-21 Undo P04-01: Accept the invitation in the acquired account (HARD TO UNDO)

- **Severity:** INFO. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Only if the migration must stop. Run by the management account (111111111111). It fails for an account that is enrolled in Control Tower (unmanage it first) and the account needs a payment method and a support plan of its own. To join again, run the invitation step of P03 first (it creates a new invitation), then this step.
- **Depends on:** P11-20
- **Why it is hard to undo:** Going back does not restore the exact earlier state. Joining changes billing and applies the organization's policies. Leaving again needs a payment method and a support plan on the account.

New shell or account? First set the variables again:

```bash
export HANDSHAKE_ID=$(aws organizations list-handshakes-for-organization --query "Handshakes[?State=='OPEN' && contains(Parties[].Id, '222222222222')].Id | [0]" --output text)
```

```bash
aws organizations remove-account-from-organization --account-id 222222222222
```

Check:

```bash
aws organizations list-accounts --query "Accounts[?Id=='222222222222'].Id" --output text
```

Expect: The check shows the earlier state.

Rollback: Run P04-01 again.

```bash
export HANDSHAKE_ID=$(aws organizations list-handshakes-for-account --query "Handshakes[?State=='OPEN' && Action=='INVITE'].Id | [0]" --output text)
aws organizations accept-handshake --handshake-id $HANDSHAKE_ID
```

### P11-22 Undo P03-03: Attach the exception SCP to the target OU (only if you chose one in P01)

- **Severity:** INFO. **About:** 10 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Only if the migration must stop. Detaches the exception again.
- **Depends on:** P11-21

New shell or account? First set the variables again:

```bash
export EXCEPTION_POLICY_ID='<id of the exception SCP>'
export TARGET_OU_ID=$(aws organizations list-organizational-units-for-parent --parent-id r-ex01 --query "OrganizationalUnits[?Name=='Acquisitions'].Id | [0]" --output text)
```

```bash
aws organizations detach-policy --policy-id $EXCEPTION_POLICY_ID --target-id $TARGET_OU_ID
```

Check:

```bash
aws organizations list-policies-for-target --target-id $TARGET_OU_ID --filter SERVICE_CONTROL_POLICY --query 'Policies[].Id' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P03-03 again.

```bash
aws organizations attach-policy --policy-id $EXCEPTION_POLICY_ID --target-id $TARGET_OU_ID
```

### P11-23 Undo P03-02: Register Root/Acquisitions in Control Tower

- **Severity:** INFO. **About:** 45 min.
- **Run as:** management-account-admin in management account (`111111111111`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Console: AWS Control Tower > Organization > 'Root/Acquisitions' > Actions > Deregister OU. Wait until it finishes before you delete the OU.
- **Depends on:** P11-22

Console: Console: AWS Control Tower > Organization > 'Root/Acquisitions' > Actions > Deregister OU. Wait until it finishes before you delete the OU.

New shell or account? First set the variables again:

```bash
export TARGET_OU_ID=$(aws organizations list-organizational-units-for-parent --parent-id r-ex01 --query "OrganizationalUnits[?Name=='Acquisitions'].Id | [0]" --output text)
```

Check:

```bash
aws controltower list-enabled-baselines --region us-east-1 --query "length(enabledBaselines[?contains(targetIdentifier, '$TARGET_OU_ID')])" --output text
```

Expect: The check shows the earlier state.

Rollback: Run P03-02 again.

### P11-24 Undo P03-01: Create the OU Root/Acquisitions

- **Severity:** INFO. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Only if the migration must stop. Works only while the OU is empty and not registered in Control Tower. Delete inner OUs first if you created several.
- **Depends on:** P11-23

New shell or account? First set the variables again:

```bash
export TARGET_OU_ID=$(aws organizations list-organizational-units-for-parent --parent-id r-ex01 --query "OrganizationalUnits[?Name=='Acquisitions'].Id | [0]" --output text)
```

```bash
aws organizations delete-organizational-unit --organizational-unit-id $TARGET_OU_ID
```

Check:

```bash
aws organizations list-organizational-units-for-parent --parent-id r-ex01 --query "length(OrganizationalUnits[?Name=='Acquisitions'])" --output text
```

Expect: The check shows the earlier state.

Rollback: Run P03-01 again.

```bash
export TARGET_OU_ID=$(aws organizations create-organizational-unit --parent-id r-ex01 --name Acquisitions --query OrganizationalUnit.Id --output text)
```

### P11-25 Undo P01-08: Create the AWSControlTowerExecution role

- **Severity:** INFO. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Only if the migration must stop. Do this only before enrolment, or after the account is unmanaged. Control Tower keeps using the role while the account is enrolled.
- **Depends on:** P11-24

```bash
aws iam detach-role-policy --role-name AWSControlTowerExecution --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-role --role-name AWSControlTowerExecution
```

Check:

```bash
aws iam get-role --role-name AWSControlTowerExecution 2>&1 | grep -q NoSuchEntity && echo OK-removed || echo NOT-CONFIRMED
```

Expect: The check shows the earlier state.

Rollback: Run P01-08 again.

```bash
aws iam create-role --role-name AWSControlTowerExecution --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:root"},"Action":"sts:AssumeRole"}]}'
aws iam attach-role-policy --role-name AWSControlTowerExecution --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

### P11-26 Undo P01-06: Delete the existing AWS Config recorders and delivery channels (HARD TO UNDO)

- **Severity:** INFO. **About:** 15 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Only if the migration must stop. Recreates the recorder and delivery channel from the saved files. Config history already delivered to S3 is not touched. After Control Tower enrolment, first remove the Control Tower recorder (see the rollback of P06-01), or Config allows only one recorder.
- **Depends on:** P11-25
- **Why it is hard to undo:** Going back does not restore the exact earlier state. Deleting a recorder stops configuration history; the saved files recreate it but the gap stays.

```bash
aws configservice put-configuration-recorder --cli-input-json file://config-recorder-us-east-1.json --region us-east-1
aws configservice put-delivery-channel --cli-input-json file://config-channel-us-east-1.json --region us-east-1
aws configservice start-configuration-recorder --configuration-recorder-name default --region us-east-1
```

Check:

```bash
aws configservice describe-configuration-recorders --region us-east-1 --query 'ConfigurationRecorders[].name' --output text
```

Expect: The check shows the earlier state.

Rollback: Run P01-06 again.

```bash
aws configservice stop-configuration-recorder --configuration-recorder-name default --region us-east-1
aws configservice delete-delivery-channel --region us-east-1 --delivery-channel-name "$(aws configservice describe-delivery-channels --region us-east-1 --query 'DeliveryChannels[0].name' --output text)"
aws configservice delete-configuration-recorder --configuration-recorder-name default --region us-east-1
```
