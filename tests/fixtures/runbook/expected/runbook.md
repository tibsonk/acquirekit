# Migration runbook: account 222222222222

Target OU: `Root/Acquisitions`. Parent organization: `o-exampleorg1`. Management account: `111111111111`. Control Tower: enabled.

AcquireKit wrote this runbook and never runs it. Every command is for a person to run, in the account named in the step, with credentials for that account. Read each step, run its commands, run its check, and stop if the check does not give the expected result. Steps marked **HARD TO UNDO** need a second pair of eyes.

Commands use shell variables such as `$TARGET_OU_ID`. A step that sets a variable says so under "Sets". Keep the same shell session, or run the "Sets" command again in the next account.

## Set before you start

- `EXTERNAL_ID_FILE`: Path to the file that holds the ExternalId of AcquireKitReadOnlyRole. Needed only for the AcquireKit re-check.

## Overview

| Phase | Steps | Hard to undo | Minutes |
|---|---|---|---|
| P00 Pre-flight checks | 5 | 0 | 42 |
| P01 Fix blockers in the acquired account | 8 | 3 | 120 |
| P03 Invite from the management account | 3 | 0 | 55 |
| P04 Accept the invitation | 1 | 1 | 5 |
| P05 Move to the target OU | 1 | 0 | 5 |
| P06 Enroll in Control Tower | 1 | 1 | 60 |
| P07 Apply the security baseline | 3 | 0 | 31 |
| P08 Network join | 16 | 2 | 635 |
| P09 Identity cutover | 6 | 0 | 72 |
| P10 Verify and clean up | 7 | 2 | 85 |
| P11 Rollback | 24 | 0 | 260 |

## P00: Pre-flight checks

Confirm who you are, what state both accounts are in, and keep evidence.

### P00-01 Confirm you are signed in to the acquired account

- **Severity:** INFO. **About:** 2 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Every later command in this runbook assumes the right account. A wrong account is the most common mistake.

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
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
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

### P01-02 Delete the root access keys (HARD TO UNDO)

- **Severity:** HIGH. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Root access keys are a standing risk and landing-zone guardrails expect none.
- **Depends on:** P00-01, P00-02
- **Why it is hard to undo:** A deleted access key cannot be restored.
- **Resolves:** LZ-ROOT-001

Console: Sign in as the root user > Security credentials > Access keys > Make inactive, wait a week, then Delete

Check:

```bash
test "$(aws iam get-account-summary --query SummaryMap.AccountAccessKeysPresent --output text)" = "0" && echo OK-no-root-keys
```

Expect: Prints OK-no-root-keys.

Rollback: While the key is only inactive, make it active again in the same page. After deletion create a new key; the old secret cannot be restored.

### P01-03 Decide: SCP 'ApprovedRegionsOnly' region restricted

- **Severity:** HIGH. **About:** 30 min.
- **Run as:** platform-team in management account (`111111111111`).
- **Why:** API calls in these Regions are denied after the move. Denied: eu-west-1, sa-east-1. Affects 1 x AWS::EC2::Instance.
- **Depends on:** P00-01, P00-02
- **Resolves:** p-regions01

```bash
aws organizations describe-policy --policy-id p-regions01 --query 'Policy.Content' --output text
```

Check:

```bash
aws organizations list-policies-for-target --target-id r-ex01 --filter SERVICE_CONTROL_POLICY --query 'Policies[].Name' --output text
```

Expect: Output matches the decision recorded in the ticket: the target OU is changed, an exception SCP is attached, or the resources are retired.

Rollback: Decision only. Detach any exception SCP you added: aws organizations detach-policy.

### P01-04 Decide: SCP 'DenyRedshiftAndIamUsers' service denied

- **Severity:** HIGH. **About:** 30 min.
- **Run as:** platform-team in management account (`111111111111`).
- **Why:** All API calls to these services are denied. Running resources may keep running, but nobody can manage them. Denied: redshift. Affects 1 x AWS::Redshift::Cluster.
- **Depends on:** P00-01, P00-02
- **Resolves:** p-nowarehouse

```bash
aws organizations describe-policy --policy-id p-nowarehouse --query 'Policy.Content' --output text
```

Check:

```bash
aws organizations list-policies-for-target --target-id r-ex01 --filter SERVICE_CONTROL_POLICY --query 'Policies[].Name' --output text
```

Expect: Output matches the decision recorded in the ticket: the target OU is changed, an exception SCP is attached, or the resources are retired.

Rollback: Decision only. Detach any exception SCP you added: aws organizations detach-policy.

### P01-05 Save the AWS Config recorder settings

- **Severity:** HIGH. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** The recorder is deleted in the next step. These files let you recreate it.
- **Depends on:** P00-01, P00-02
- **Resolves:** LZ-CT-001

```bash
aws configservice describe-configuration-recorders --region us-east-1 --query '{ConfigurationRecorder: ConfigurationRecorders[0]}' > config-recorder-us-east-1.json && aws configservice describe-delivery-channels --region us-east-1 --query '{DeliveryChannel: DeliveryChannels[0]}' > config-channel-us-east-1.json
```

Check:

```bash
test -s config-recorder-us-east-1.json && test -s config-channel-us-east-1.json && echo OK-us-east-1
```

Expect: Prints one OK line per Region.

Rollback: Delete the local files.

### P01-06 Delete the existing AWS Config recorders (HARD TO UNDO)

- **Severity:** HIGH. **About:** 15 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Control Tower cannot enrol an account that already has a Config recorder or delivery channel.
- **Depends on:** P01-05
- **Why it is hard to undo:** Deleting a recorder stops configuration history; the saved files recreate it but the gap stays.
- **Resolves:** LZ-CT-001

```bash
aws configservice stop-configuration-recorder --configuration-recorder-name default --region us-east-1
aws configservice delete-delivery-channel --delivery-channel-name "$(aws configservice describe-delivery-channels --region us-east-1 --query 'DeliveryChannels[0].name' --output text)"
aws configservice delete-configuration-recorder --configuration-recorder-name default --region us-east-1
```

Check:

```bash
test "$(aws configservice describe-configuration-recorders --region us-east-1 --query 'length(ConfigurationRecorders)' --output text)" = "0" && echo OK-us-east-1
```

Expect: Prints one OK line per Region.

Rollback: Recreates the recorder and delivery channel from the saved files. Config history already delivered to S3 is not touched.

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
aws guardduty disassociate-from-administrator-account --detector-id 22222222222222222222222222222222 --region eu-west-1
```

Check:

```bash
aws guardduty get-administrator-account --detector-id 22222222222222222222222222222222 --region eu-west-1 --query 'Administrator.AccountId' --output text
```

Expect: Each command prints None or fails with no administrator.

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

Rollback: Do this only before enrolment. Control Tower keeps using the role afterwards.

```bash
aws iam detach-role-policy --role-name AWSControlTowerExecution --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-role --role-name AWSControlTowerExecution
```

## P03: Invite from the management account

Prepare the target OU and send the invitation.

### P03-01 Create the OU Root/Acquisitions

- **Severity:** MEDIUM. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** No onboarding OU found. Create 'Acquisitions' under the root with a restrictive SCP, enrol the account there, then move it to its workload OU.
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

Rollback: Works only while the OU is empty. Delete inner OUs first if you created several.

```bash
aws organizations delete-organizational-unit --organizational-unit-id $TARGET_OU_ID
```

### P03-02 Register Root/Acquisitions in Control Tower

- **Severity:** INFO. **About:** 45 min.
- **Run as:** management-account-admin in management account (`111111111111`), Region `us-east-1`.
- **Why:** Control Tower only enrols accounts that are in a registered OU.
- **Depends on:** P03-01

Console: AWS Control Tower > Organization > select 'Root/Acquisitions' > Actions > Register OU

Check:

```bash
aws controltower list-enabled-baselines --region us-east-1 --query "enabledBaselines[?contains(targetIdentifier, '$TARGET_OU_ID')].statusSummary.status" --output text
```

Expect: Prints SUCCEEDED.

Rollback: Control Tower > Organization > 'Root/Acquisitions' > Actions > Deregister OU.

### P03-03 Invite account 222222222222 to the organization

- **Severity:** INFO. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** A standalone account joins by accepting an invitation from the management account.
- **Depends on:** P03-02
- **Sets:** `$HANDSHAKE_ID`

```bash
export HANDSHAKE_ID=$(aws organizations invite-account-to-organization --target Id=222222222222,Type=ACCOUNT --notes 'AcquireKit migration' --query Handshake.Id --output text)
```

Check:

```bash
aws organizations describe-handshake --handshake-id $HANDSHAKE_ID --query Handshake.State --output text
```

Expect: Prints OPEN.

Rollback: Works while the invitation is still OPEN.

```bash
aws organizations cancel-handshake --handshake-id $HANDSHAKE_ID
```

## P04: Accept the invitation

Join the parent organization.

### P04-01 Accept the invitation in the acquired account (HARD TO UNDO)

- **Severity:** MEDIUM. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** The account joins the parent organization when its administrator accepts.
- **Depends on:** P03-03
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

Rollback (run as management-account-admin in management account, `111111111111`): Run by the management account (111111111111). The account must have a payment method and support plan of its own.

```bash
aws organizations remove-account-from-organization --account-id 222222222222
```

## P05: Move to the target OU

Place the account where the intended SCPs and controls apply.

### P05-01 Move the account to Root/Acquisitions

- **Severity:** MEDIUM. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** SCPs and controls on the target OU apply at once. Do this only after the SCP decisions in P01 are closed.
- **Depends on:** P04-01, P01-01, P01-02, P01-03, P01-04, P01-05, P01-06, P01-07, P01-08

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
aws configservice describe-configuration-recorders --region us-east-1 --query 'ConfigurationRecorders[].name' --output text
```

Expect: Run in the acquired account. The list includes the Control Tower recorder (aws-controltower-BaselineConfigRecorder). The console shows the account as Enrolled.

Rollback: Control Tower > Organization > select the account > Actions > Unmanage account, then delete the baseline resources it left behind. Plan this as a manual clean-up.

## P07: Apply the security baseline

Enrol the account in the central security services.

### P07-01 Read the account's e-mail address

- **Severity:** INFO. **About:** 1 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** GuardDuty and Security Hub identify member accounts by id and e-mail.
- **Depends on:** P06-01
- **Sets:** `$ACQUIRED_EMAIL`

```bash
export ACQUIRED_EMAIL=$(aws organizations describe-account --account-id 222222222222 --query Account.Email --output text)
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
- **Why:** Run in the GuardDuty delegated administrator account (Audit account). Regions: us-east-1 us-east-2.
- **Depends on:** P07-01
- **Resolves:** LZ-SEC-GuardDuty

```bash
for r in us-east-1 us-east-2; do d=$(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text); aws guardduty create-members --region $r --detector-id $d --account-details AccountId=222222222222,Email=$ACQUIRED_EMAIL; done
```

Check:

```bash
for r in us-east-1 us-east-2; do d=$(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text); aws guardduty get-members --region $r --detector-id $d --account-ids 222222222222 --query 'Members[0].RelationshipStatus' --output text; done
```

Expect: Every Region prints Enabled (or Invited until the member accepts).

Rollback: Run in the same administrator account.

```bash
for r in us-east-1 us-east-2; do d=$(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text); aws guardduty disassociate-members --region $r --detector-id $d --account-ids 222222222222; aws guardduty delete-members --region $r --detector-id $d --account-ids 222222222222; done
```

### P07-03 Enrol the account in Security Hub

- **Severity:** INFO. **About:** 15 min.
- **Run as:** security-admin in Audit account (`333333333333`).
- **Why:** Run in the Security Hub delegated administrator account (Audit account). Regions: us-east-1 us-east-2.
- **Depends on:** P07-01
- **Resolves:** LZ-SEC-SecurityHub

```bash
for r in us-east-1 us-east-2; do aws securityhub create-members --region $r --account-details AccountId=222222222222,Email=$ACQUIRED_EMAIL; done
```

Check:

```bash
for r in us-east-1 us-east-2; do aws securityhub get-members --region $r --account-ids 222222222222 --query 'Members[0].MemberStatus' --output text; done
```

Expect: Every Region prints Enabled (or Associated).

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
- **Sets:** `$TGW_ID_EU_WEST_1`, `$TGW_ID_US_EAST_1`, `$TGW_SHARE_ARN_EU_WEST_1`, `$TGW_SHARE_ARN_US_EAST_1`

```bash
export TGW_ID_EU_WEST_1=$(aws ec2 describe-transit-gateways --region eu-west-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_ID_US_EAST_1=$(aws ec2 describe-transit-gateways --region us-east-1 --query 'TransitGateways[0].TransitGatewayId' --output text)
export TGW_SHARE_ARN_EU_WEST_1=$(aws ram list-resources --resource-owner SELF --resource-type ec2:TransitGateway --region eu-west-1 --query "resources[?contains(arn, '$TGW_ID_EU_WEST_1')].resourceShareArn | [0]" --output text)
export TGW_SHARE_ARN_US_EAST_1=$(aws ram list-resources --resource-owner SELF --resource-type ec2:TransitGateway --region us-east-1 --query "resources[?contains(arn, '$TGW_ID_US_EAST_1')].resourceShareArn | [0]" --output text)
```

Check:

```bash
test "$TGW_ID_EU_WEST_1" != "None" && test -n "$TGW_ID_EU_WEST_1" && echo OK-TGW_ID_EU_WEST_1
test "$TGW_ID_US_EAST_1" != "None" && test -n "$TGW_ID_US_EAST_1" && echo OK-TGW_ID_US_EAST_1
test "$TGW_SHARE_ARN_EU_WEST_1" != "None" && test -n "$TGW_SHARE_ARN_EU_WEST_1" && echo OK-TGW_SHARE_ARN_EU_WEST_1
test "$TGW_SHARE_ARN_US_EAST_1" != "None" && test -n "$TGW_SHARE_ARN_US_EAST_1" && echo OK-TGW_SHARE_ARN_US_EAST_1
```

Expect: Every variable prints OK. If one prints nothing, the Region has no shared transit gateway: ask the network team to create one first.

Rollback: Read-only. Nothing to undo.

### P08-02 Build a replacement for vpc-0aaa0000000000001 on 10.1.0.0/16

- **Severity:** CRITICAL. **About:** 30 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** 10.0.0.0/16 overlaps 10.0.0.0/16 (us-east-1). Build the replacement VPC with the same subnet layout, shifted into the free range.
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

Rollback: Safe while nothing runs in the new VPC.

```bash
for s in $NEW_SUBNET_1_1 $NEW_SUBNET_1_2; do aws ec2 delete-subnet --subnet-id $s --region us-east-1; done
aws ec2 delete-vpc --vpc-id $NEW_VPC_1 --region us-east-1
```

### P08-03 Move the workloads from vpc-0aaa0000000000001 to the new VPC (HARD TO UNDO)

- **Severity:** CRITICAL. **About:** 240 min.
- **Run as:** application-owner in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Recreate or re-launch each workload in the new subnets (EC2, RDS, Lambda VPC configuration, endpoints, security groups). Only the application owner knows the order.
- **Depends on:** P08-02
- **Why it is hard to undo:** Moving a database or stateful workload usually has a cut-over window that cannot be repeated cheaply.

Console: EC2 / RDS / Lambda consoles: move each resource that uses vpc-0aaa0000000000001 to the subnets of the new VPC

Check:

```bash
aws ec2 describe-network-interfaces --filters Name=vpc-id,Values=vpc-0aaa0000000000001 --region us-east-1 --query 'length(NetworkInterfaces)' --output text
```

Expect: Prints 0 when nothing is left in the old VPC.

Rollback: Point the workloads back at the old VPC. Keep the old VPC until the check passes and the owners sign off.

### P08-04 Share the transit gateway in us-east-1 with the account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `us-east-1`.
- **Why:** Run in the Network Hub account.
- **Depends on:** P08-03

```bash
aws ram associate-resource-share --resource-share-arn $TGW_SHARE_ARN_US_EAST_1 --principals 222222222222 --region us-east-1
```

Check:

```bash
aws ram get-resource-share-associations --association-type PRINCIPAL --principal 222222222222 --resource-share-arns $TGW_SHARE_ARN_US_EAST_1 --region us-east-1 --query 'resourceShareAssociations[].status' --output text
```

Expect: Prints ASSOCIATED.

Rollback: Run in the same network account.

```bash
aws ram disassociate-resource-share --resource-share-arn $TGW_SHARE_ARN_US_EAST_1 --principals 222222222222 --region us-east-1
```

### P08-05 Attach the new VPC to the transit gateway

- **Severity:** MEDIUM. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Attach one subnet per Availability Zone in us-east-1.
- **Depends on:** P08-04
- **Sets:** `$TGW_ATTACHMENT_1`

```bash
export TGW_ATTACHMENT_1=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_US_EAST_1 --vpc-id $NEW_VPC_1 --subnet-ids $NEW_SUBNET_1_1 $NEW_SUBNET_1_2 --region us-east-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

Check:

```bash
aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_1 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text
```

Expect: Prints pendingAcceptance (accept it in the next step) or available.

Rollback: Traffic over the attachment stops.

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_1 --region us-east-1
```

### P08-06 Accept the attachment in the network account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `us-east-1`.
- **Why:** Needed when the transit gateway does not accept attachments automatically. Safe to run when it does.
- **Depends on:** P08-05

```bash
aws ec2 accept-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_1 --region us-east-1 || true
```

Check:

```bash
test "$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_1 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text)" = "available" && echo OK-available
```

Expect: Prints OK-available.

Rollback: Rejects the attachment.

```bash
aws ec2 reject-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_1 --region us-east-1
```

### P08-07 Route the parent ranges through the transit gateway for $NEW_VPC_1

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Adds one route per parent range to every route table of the VPC.
- **Depends on:** P08-06

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_US_EAST_1 --region us-east-1; done; done
```

Check:

```bash
aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query "length(RouteTables[].Routes[?TransitGatewayId=='$TGW_ID_US_EAST_1'][])" --output text
```

Expect: Prints a number above 0.

Rollback: Removes the routes again.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region us-east-1; done; done
```

### P08-08 Build a replacement for vpc-0aaa0000000000002 on 10.2.0.0/24

- **Severity:** CRITICAL. **About:** 30 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** 10.0.5.0/24 overlaps 10.0.0.0/16 (us-east-1). Build the replacement VPC with the same subnet layout, shifted into the free range.
- **Depends on:** P08-07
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

Rollback: Safe while nothing runs in the new VPC.

```bash
for s in $NEW_SUBNET_2_1; do aws ec2 delete-subnet --subnet-id $s --region us-east-1; done
aws ec2 delete-vpc --vpc-id $NEW_VPC_2 --region us-east-1
```

### P08-09 Move the workloads from vpc-0aaa0000000000002 to the new VPC (HARD TO UNDO)

- **Severity:** CRITICAL. **About:** 240 min.
- **Run as:** application-owner in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Recreate or re-launch each workload in the new subnets (EC2, RDS, Lambda VPC configuration, endpoints, security groups). Only the application owner knows the order.
- **Depends on:** P08-08
- **Why it is hard to undo:** Moving a database or stateful workload usually has a cut-over window that cannot be repeated cheaply.

Console: EC2 / RDS / Lambda consoles: move each resource that uses vpc-0aaa0000000000002 to the subnets of the new VPC

Check:

```bash
aws ec2 describe-network-interfaces --filters Name=vpc-id,Values=vpc-0aaa0000000000002 --region us-east-1 --query 'length(NetworkInterfaces)' --output text
```

Expect: Prints 0 when nothing is left in the old VPC.

Rollback: Point the workloads back at the old VPC. Keep the old VPC until the check passes and the owners sign off.

### P08-10 Attach the new VPC to the transit gateway

- **Severity:** MEDIUM. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Attach one subnet per Availability Zone in us-east-1.
- **Depends on:** P08-09
- **Sets:** `$TGW_ATTACHMENT_2`

```bash
export TGW_ATTACHMENT_2=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_US_EAST_1 --vpc-id $NEW_VPC_2 --subnet-ids $NEW_SUBNET_2_1 --region us-east-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

Check:

```bash
aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_2 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text
```

Expect: Prints pendingAcceptance (accept it in the next step) or available.

Rollback: Traffic over the attachment stops.

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_2 --region us-east-1
```

### P08-11 Accept the attachment in the network account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `us-east-1`.
- **Why:** Needed when the transit gateway does not accept attachments automatically. Safe to run when it does.
- **Depends on:** P08-10

```bash
aws ec2 accept-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_2 --region us-east-1 || true
```

Check:

```bash
test "$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_2 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text)" = "available" && echo OK-available
```

Expect: Prints OK-available.

Rollback: Rejects the attachment.

```bash
aws ec2 reject-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_2 --region us-east-1
```

### P08-12 Route the parent ranges through the transit gateway for $NEW_VPC_2

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Adds one route per parent range to every route table of the VPC.
- **Depends on:** P08-11

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_US_EAST_1 --region us-east-1; done; done
```

Check:

```bash
aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query "length(RouteTables[].Routes[?TransitGatewayId=='$TGW_ID_US_EAST_1'][])" --output text
```

Expect: Prints a number above 0.

Rollback: Removes the routes again.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region us-east-1; done; done
```

### P08-13 Share the transit gateway in eu-west-1 with the account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `eu-west-1`.
- **Why:** Run in the Network Hub account.
- **Depends on:** P08-12

```bash
aws ram associate-resource-share --resource-share-arn $TGW_SHARE_ARN_EU_WEST_1 --principals 222222222222 --region eu-west-1
```

Check:

```bash
aws ram get-resource-share-associations --association-type PRINCIPAL --principal 222222222222 --resource-share-arns $TGW_SHARE_ARN_EU_WEST_1 --region eu-west-1 --query 'resourceShareAssociations[].status' --output text
```

Expect: Prints ASSOCIATED.

Rollback: Run in the same network account.

```bash
aws ram disassociate-resource-share --resource-share-arn $TGW_SHARE_ARN_EU_WEST_1 --principals 222222222222 --region eu-west-1
```

### P08-14 Attach vpc-0aaa0000000000003 to the transit gateway

- **Severity:** MEDIUM. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `eu-west-1`.
- **Why:** Attach one subnet per Availability Zone in eu-west-1.
- **Depends on:** P08-13
- **Sets:** `$TGW_ATTACHMENT_3`

```bash
export TGW_ATTACHMENT_3=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_EU_WEST_1 --vpc-id vpc-0aaa0000000000003 --subnet-ids subnet-0aaa00000000003a --region eu-west-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

Check:

```bash
aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_3 --region eu-west-1 --query 'TransitGatewayVpcAttachments[0].State' --output text
```

Expect: Prints pendingAcceptance (accept it in the next step) or available.

Rollback: Traffic over the attachment stops.

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_3 --region eu-west-1
```

### P08-15 Accept the attachment in the network account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `eu-west-1`.
- **Why:** Needed when the transit gateway does not accept attachments automatically. Safe to run when it does.
- **Depends on:** P08-14

```bash
aws ec2 accept-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_3 --region eu-west-1 || true
```

Check:

```bash
test "$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_3 --region eu-west-1 --query 'TransitGatewayVpcAttachments[0].State' --output text)" = "available" && echo OK-available
```

Expect: Prints OK-available.

Rollback: Rejects the attachment.

```bash
aws ec2 reject-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_3 --region eu-west-1
```

### P08-16 Route the parent ranges through the transit gateway for vpc-0aaa0000000000003

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `eu-west-1`.
- **Why:** Adds one route per parent range to every route table of the VPC.
- **Depends on:** P08-15

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_EU_WEST_1 --region eu-west-1; done; done
```

Check:

```bash
aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query "length(RouteTables[].Routes[?TransitGatewayId=='$TGW_ID_EU_WEST_1'][])" --output text
```

Expect: Prints a number above 0.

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
test "$SSO_INSTANCE_ARN" != "None" && echo OK-instance
```

Expect: Prints OK-instance. If it fails, IAM Identity Center is not enabled in this Region.

Rollback: Read-only. Nothing to undo.

### P09-03 Permission set AdministratorAccess and group Acq-222222222222-AdministratorAccess for account 222222222222

- **Severity:** HIGH. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Replaces the role(s) Admin. Inline policies are not copied: recreate them in the permission set.
- **Depends on:** P09-02
- **Resolves:** identity:AdministratorAccess
- **Sets:** `$PS_ARN_1`, `$GROUP_ID_1`

```bash
export PS_ARN_1=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="AdministratorAccess" {print $2}')
[ -n "$PS_ARN_1" ] || export PS_ARN_1=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name AdministratorAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_1 --managed-policy-arn arn:aws:iam::aws:policy/AdministratorAccess --region us-east-1 || true
export GROUP_ID_1=$(aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-AdministratorAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_1 --principal-type GROUP --principal-id $GROUP_ID_1 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_1 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
```

Expect: Prints the group id.

Rollback: Removes the assignment and the new group. The permission set stays (other accounts may use it).

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_1 --principal-type GROUP --principal-id $GROUP_ID_1 --region us-east-1
aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_1 --region us-east-1
```

### P09-04 Permission set PowerUserAccess and group Acq-222222222222-PowerUserAccess for account 222222222222

- **Severity:** MEDIUM. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Replaces the role(s) CorpSamlOps. Inline policies are not copied: recreate them in the permission set.
- **Depends on:** P09-03
- **Resolves:** identity:PowerUserAccess
- **Sets:** `$PS_ARN_2`, `$GROUP_ID_2`

```bash
export PS_ARN_2=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="PowerUserAccess" {print $2}')
[ -n "$PS_ARN_2" ] || export PS_ARN_2=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name PowerUserAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_2 --managed-policy-arn arn:aws:iam::aws:policy/PowerUserAccess --region us-east-1 || true
export GROUP_ID_2=$(aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-PowerUserAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_2 --principal-type GROUP --principal-id $GROUP_ID_2 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_2 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
```

Expect: Prints the group id.

Rollback: Removes the assignment and the new group. The permission set stays (other accounts may use it).

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_2 --principal-type GROUP --principal-id $GROUP_ID_2 --region us-east-1
aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_2 --region us-east-1
```

### P09-05 Permission set ReadOnlyAccess and group Acq-222222222222-ReadOnlyAccess for account 222222222222

- **Severity:** MEDIUM. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Replaces the role(s) ReadOnlyDev. Inline policies are not copied: recreate them in the permission set.
- **Depends on:** P09-04
- **Resolves:** identity:ReadOnlyAccess
- **Sets:** `$PS_ARN_3`, `$GROUP_ID_3`

```bash
export PS_ARN_3=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="ReadOnlyAccess" {print $2}')
[ -n "$PS_ARN_3" ] || export PS_ARN_3=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name ReadOnlyAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_3 --managed-policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess --region us-east-1 || true
export GROUP_ID_3=$(aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-ReadOnlyAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_3 --principal-type GROUP --principal-id $GROUP_ID_3 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_3 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
```

Expect: Prints the group id.

Rollback: Removes the assignment and the new group. The permission set stays (other accounts may use it).

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_3 --principal-type GROUP --principal-id $GROUP_ID_3 --region us-east-1
aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_3 --region us-east-1
```

### P09-06 Review the outside trust of role PartnerAccess

- **Severity:** MEDIUM. **About:** 15 min.
- **Run as:** security-admin in acquired account (`222222222222`).
- **Why:** Trusts 444444444444, which is outside the parent organization.
- **Depends on:** P09-05
- **Resolves:** identity:PartnerAccess

```bash
aws iam get-role --role-name PartnerAccess --query Role.AssumeRolePolicyDocument --output json
```

Check:

```bash
aws iam get-role --role-name PartnerAccess --query 'Role.AssumeRolePolicyDocument.Statement[].Condition' --output json
```

Expect: Shows an aws:PrincipalOrgID or ExternalId condition, or the call fails because the role was deleted.

Rollback: Restore the trust policy from acquired-222222222222-iam-backup.json (step P00-03): aws iam update-assume-role-policy.

## P10: Verify and clean up

Prove the result and remove what is no longer needed.

### P10-01 Verify the account is active in the target OU

- **Severity:** INFO. **About:** 2 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Proves the move and the membership.
- **Depends on:** P05-01

```bash
aws organizations describe-account --account-id 222222222222 --query 'Account.[Status,JoinedMethod]' --output text
aws organizations list-parents --child-id 222222222222 --query 'Parents[0].Id' --output text
```

Check:

```bash
test "$(aws organizations describe-account --account-id 222222222222 --query Account.Status --output text)" = "ACTIVE" && test "$(aws organizations list-parents --child-id 222222222222 --query 'Parents[0].Id' --output text)" = "$TARGET_OU_ID" && echo OK-placed
```

Expect: Prints OK-placed.

Rollback: Read-only. Nothing to undo.

### P10-02 Verify with AcquireKit again

- **Severity:** INFO. **About:** 15 min.
- **Run as:** platform-team in operator workstation (`111111111111`).
- **Why:** Scan the account and run the landing-zone check once more. The blocker findings must be gone.
- **Depends on:** P10-01

```bash
acquirekit landing-zone collect-account --target-account 222222222222 --role-arn arn:aws:iam::222222222222:role/AcquireKitReadOnlyRole --external-id-file $EXTERNAL_ID_FILE --inventory inventory.json --output-dir verify
acquirekit landing-zone check --inventory inventory.json --org-snapshot organization_snapshot.json --account-state verify/account_state.json --target-ou $TARGET_OU_ID --output-dir verify
```

Check:

```bash
grep -c '"severity": "\(CRITICAL\|HIGH\)"' verify/landing_zone_report.json || true
```

Expect: Prints 0 for CRITICAL and HIGH findings, or only findings you accepted.

Rollback: Read-only. Delete the verify folder.

### P10-03 Verify the security administrator

- **Severity:** INFO. **About:** 3 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** GuardDuty in the home Region must report the delegated administrator.
- **Depends on:** P10-01

```bash
d=$(aws guardduty list-detectors --region us-east-1 --query 'DetectorIds[0]' --output text); aws guardduty get-administrator-account --detector-id $d --region us-east-1 --query 'Administrator.AccountId' --output text
```

Check:

```bash
d=$(aws guardduty list-detectors --region us-east-1 --query 'DetectorIds[0]' --output text); test "$(aws guardduty get-administrator-account --detector-id $d --region us-east-1 --query 'Administrator.AccountId' --output text)" = "333333333333" && echo OK-admin
```

Expect: Prints OK-admin.

Rollback: Read-only. Nothing to undo.

### P10-04 Delete the unused default VPCs

- **Severity:** LOW. **About:** 20 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Default VPCs in 2 Region(s) are not attached to the shared network. Check that nothing runs in them first.
- **Depends on:** P10-01
- **Resolves:** LZ-VPC-001

```bash
for s in $(aws ec2 describe-subnets --filters Name=vpc-id,Values=vpc-0def0000000000002 --region eu-west-1 --query 'Subnets[].SubnetId' --output text); do aws ec2 delete-subnet --subnet-id $s --region eu-west-1; done; for g in $(aws ec2 describe-internet-gateways --filters Name=attachment.vpc-id,Values=vpc-0def0000000000002 --region eu-west-1 --query 'InternetGateways[].InternetGatewayId' --output text); do aws ec2 detach-internet-gateway --internet-gateway-id $g --vpc-id vpc-0def0000000000002 --region eu-west-1; aws ec2 delete-internet-gateway --internet-gateway-id $g --region eu-west-1; done; aws ec2 delete-vpc --vpc-id vpc-0def0000000000002 --region eu-west-1
for s in $(aws ec2 describe-subnets --filters Name=vpc-id,Values=vpc-0def0000000000001 --region us-east-1 --query 'Subnets[].SubnetId' --output text); do aws ec2 delete-subnet --subnet-id $s --region us-east-1; done; for g in $(aws ec2 describe-internet-gateways --filters Name=attachment.vpc-id,Values=vpc-0def0000000000001 --region us-east-1 --query 'InternetGateways[].InternetGatewayId' --output text); do aws ec2 detach-internet-gateway --internet-gateway-id $g --vpc-id vpc-0def0000000000001 --region us-east-1; aws ec2 delete-internet-gateway --internet-gateway-id $g --region us-east-1; done; aws ec2 delete-vpc --vpc-id vpc-0def0000000000001 --region us-east-1
```

Check:

```bash
for r in eu-west-1 us-east-1; do aws ec2 describe-vpcs --region $r --filters Name=is-default,Values=true --query 'length(Vpcs)' --output text; done
```

Expect: Every Region prints 0.

Rollback: Creates new default VPCs (new ids, same default ranges).

```bash
for r in eu-west-1 us-east-1; do aws ec2 create-default-vpc --region $r; done
```

### P10-05 Delete the duplicate account-level CloudTrail trails (HARD TO UNDO)

- **Severity:** LOW. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Control Tower's organization trail now records the same events. Confirm the central log archive has them first.
- **Depends on:** P10-01
- **Why it is hard to undo:** A deleted trail stops delivering to its bucket until you recreate it.
- **Resolves:** LZ-CT-002

```bash
aws cloudtrail delete-trail --name legacy-trail --region us-east-1
```

Check:

```bash
aws cloudtrail describe-trails --query 'trailList[].[Name,IsOrganizationTrail]' --output text
```

Expect: Only organization trails are listed.

Rollback: Recreate the trail with aws cloudtrail create-trail using the name(s) legacy-trail and the same S3 bucket. Logs already delivered stay in the bucket.

### P10-06 Remove the AcquireKit read-only role

- **Severity:** INFO. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** The assessment is over. Remove the access you gave it.
- **Depends on:** P10-01

```bash
aws cloudformation delete-stack --stack-name AcquireKitReadOnlyRole --region us-east-1
```

Check:

```bash
aws iam get-role --role-name AcquireKitReadOnlyRole >/dev/null 2>&1 && echo STILL-THERE || echo OK-removed
```

Expect: Prints OK-removed. Use the Region where you created the stack if it was not us-east-1.

Rollback: Deploy the customer template (acquirekit/iam/acquired_role.yaml) again.

### P10-07 Retire the old IAM users and human roles (HARD TO UNDO)

- **Severity:** MEDIUM. **About:** 30 min.
- **Run as:** identity-admin in acquired account (`222222222222`).
- **Why:** After two weeks of working Identity Center sign-ins, delete what P09 replaced.
- **Depends on:** P10-01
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

### P11-01 Undo P09-05: Permission set ReadOnlyAccess and group Acq-222222222222-ReadOnlyAccess for account 222222222222

- **Severity:** INFO. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Removes the assignment and the new group. The permission set stays (other accounts may use it).
- **Depends on:** P10-07

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_3 --principal-type GROUP --principal-id $GROUP_ID_3 --region us-east-1
aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_3 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_3 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
```

Expect: The check from P09-05 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P09-05.

```bash
export PS_ARN_3=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="ReadOnlyAccess" {print $2}')
[ -n "$PS_ARN_3" ] || export PS_ARN_3=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name ReadOnlyAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_3 --managed-policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess --region us-east-1 || true
export GROUP_ID_3=$(aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-ReadOnlyAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_3 --principal-type GROUP --principal-id $GROUP_ID_3 --region us-east-1
```

### P11-02 Undo P09-04: Permission set PowerUserAccess and group Acq-222222222222-PowerUserAccess for account 222222222222

- **Severity:** INFO. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Removes the assignment and the new group. The permission set stays (other accounts may use it).
- **Depends on:** P11-01

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_2 --principal-type GROUP --principal-id $GROUP_ID_2 --region us-east-1
aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_2 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_2 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
```

Expect: The check from P09-04 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P09-04.

```bash
export PS_ARN_2=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="PowerUserAccess" {print $2}')
[ -n "$PS_ARN_2" ] || export PS_ARN_2=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name PowerUserAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_2 --managed-policy-arn arn:aws:iam::aws:policy/PowerUserAccess --region us-east-1 || true
export GROUP_ID_2=$(aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-PowerUserAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_2 --principal-type GROUP --principal-id $GROUP_ID_2 --region us-east-1
```

### P11-03 Undo P09-03: Permission set AdministratorAccess and group Acq-222222222222-AdministratorAccess for account 222222222222

- **Severity:** INFO. **About:** 15 min.
- **Run as:** identity-admin in Management account (`111111111111`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Removes the assignment and the new group. The permission set stays (other accounts may use it).
- **Depends on:** P11-02

```bash
aws sso-admin delete-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_1 --principal-type GROUP --principal-id $GROUP_ID_1 --region us-east-1
aws identitystore delete-group --identity-store-id $IDENTITY_STORE_ID --group-id $GROUP_ID_1 --region us-east-1
```

Check:

```bash
aws sso-admin list-account-assignments --instance-arn $SSO_INSTANCE_ARN --account-id 222222222222 --permission-set-arn $PS_ARN_1 --region us-east-1 --query 'AccountAssignments[].PrincipalId' --output text
```

Expect: The check from P09-03 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P09-03.

```bash
export PS_ARN_1=$(for p in $(aws sso-admin list-permission-sets --instance-arn $SSO_INSTANCE_ARN --region us-east-1 --query 'PermissionSets[]' --output text); do aws sso-admin describe-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $p --region us-east-1 --query 'PermissionSet.[Name,PermissionSetArn]' --output text; done | awk '$1=="AdministratorAccess" {print $2}')
[ -n "$PS_ARN_1" ] || export PS_ARN_1=$(aws sso-admin create-permission-set --instance-arn $SSO_INSTANCE_ARN --name AdministratorAccess --session-duration PT8H --region us-east-1 --query PermissionSet.PermissionSetArn --output text)
aws sso-admin attach-managed-policy-to-permission-set --instance-arn $SSO_INSTANCE_ARN --permission-set-arn $PS_ARN_1 --managed-policy-arn arn:aws:iam::aws:policy/AdministratorAccess --region us-east-1 || true
export GROUP_ID_1=$(aws identitystore create-group --identity-store-id $IDENTITY_STORE_ID --display-name 'Acq-222222222222-AdministratorAccess' --region us-east-1 --query GroupId --output text)
aws sso-admin create-account-assignment --instance-arn $SSO_INSTANCE_ARN --target-id 222222222222 --target-type AWS_ACCOUNT --permission-set-arn $PS_ARN_1 --principal-type GROUP --principal-id $GROUP_ID_1 --region us-east-1
```

### P11-04 Undo P08-16: Route the parent ranges through the transit gateway for vpc-0aaa0000000000003

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `eu-west-1`.
- **Why:** Only if the migration must stop. Removes the routes again.
- **Depends on:** P11-03

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region eu-west-1; done; done
```

Check:

```bash
aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query "length(RouteTables[].Routes[?TransitGatewayId=='$TGW_ID_EU_WEST_1'][])" --output text
```

Expect: The check from P08-16 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-16.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=vpc-0aaa0000000000003 --region eu-west-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_EU_WEST_1 --region eu-west-1; done; done
```

### P11-05 Undo P08-15: Accept the attachment in the network account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `eu-west-1`.
- **Why:** Only if the migration must stop. Rejects the attachment.
- **Depends on:** P11-04

```bash
aws ec2 reject-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_3 --region eu-west-1
```

Check:

```bash
test "$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_3 --region eu-west-1 --query 'TransitGatewayVpcAttachments[0].State' --output text)" = "available" && echo OK-available
```

Expect: The check from P08-15 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-15.

```bash
aws ec2 accept-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_3 --region eu-west-1 || true
```

### P11-06 Undo P08-14: Attach vpc-0aaa0000000000003 to the transit gateway

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `eu-west-1`.
- **Why:** Only if the migration must stop. Traffic over the attachment stops.
- **Depends on:** P11-05

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_3 --region eu-west-1
```

Check:

```bash
aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_3 --region eu-west-1 --query 'TransitGatewayVpcAttachments[0].State' --output text
```

Expect: The check from P08-14 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-14.

```bash
export TGW_ATTACHMENT_3=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_EU_WEST_1 --vpc-id vpc-0aaa0000000000003 --subnet-ids subnet-0aaa00000000003a --region eu-west-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

### P11-07 Undo P08-13: Share the transit gateway in eu-west-1 with the account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `eu-west-1`.
- **Why:** Only if the migration must stop. Run in the same network account.
- **Depends on:** P11-06

```bash
aws ram disassociate-resource-share --resource-share-arn $TGW_SHARE_ARN_EU_WEST_1 --principals 222222222222 --region eu-west-1
```

Check:

```bash
aws ram get-resource-share-associations --association-type PRINCIPAL --principal 222222222222 --resource-share-arns $TGW_SHARE_ARN_EU_WEST_1 --region eu-west-1 --query 'resourceShareAssociations[].status' --output text
```

Expect: The check from P08-13 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-13.

```bash
aws ram associate-resource-share --resource-share-arn $TGW_SHARE_ARN_EU_WEST_1 --principals 222222222222 --region eu-west-1
```

### P11-08 Undo P08-12: Route the parent ranges through the transit gateway for $NEW_VPC_2

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Removes the routes again.
- **Depends on:** P11-07

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region us-east-1; done; done
```

Check:

```bash
aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query "length(RouteTables[].Routes[?TransitGatewayId=='$TGW_ID_US_EAST_1'][])" --output text
```

Expect: The check from P08-12 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-12.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_2 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_US_EAST_1 --region us-east-1; done; done
```

### P11-09 Undo P08-11: Accept the attachment in the network account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Rejects the attachment.
- **Depends on:** P11-08

```bash
aws ec2 reject-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_2 --region us-east-1
```

Check:

```bash
test "$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_2 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text)" = "available" && echo OK-available
```

Expect: The check from P08-11 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-11.

```bash
aws ec2 accept-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_2 --region us-east-1 || true
```

### P11-10 Undo P08-10: Attach the new VPC to the transit gateway

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Traffic over the attachment stops.
- **Depends on:** P11-09

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_2 --region us-east-1
```

Check:

```bash
aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_2 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text
```

Expect: The check from P08-10 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-10.

```bash
export TGW_ATTACHMENT_2=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_US_EAST_1 --vpc-id $NEW_VPC_2 --subnet-ids $NEW_SUBNET_2_1 --region us-east-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

### P11-11 Undo P08-08: Build a replacement for vpc-0aaa0000000000002 on 10.2.0.0/24

- **Severity:** INFO. **About:** 30 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Safe while nothing runs in the new VPC.
- **Depends on:** P11-10

```bash
for s in $NEW_SUBNET_2_1; do aws ec2 delete-subnet --subnet-id $s --region us-east-1; done
aws ec2 delete-vpc --vpc-id $NEW_VPC_2 --region us-east-1
```

Check:

```bash
aws ec2 describe-vpcs --vpc-ids $NEW_VPC_2 --region us-east-1 --query 'Vpcs[0].CidrBlock' --output text
```

Expect: The check from P08-08 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-08.

```bash
export NEW_VPC_2=$(aws ec2 create-vpc --cidr-block 10.2.0.0/24 --region us-east-1 --tag-specifications 'ResourceType=vpc,Tags=[{Key=Name,Value=readdressed-vpc-0aaa0000000000002}]' --query Vpc.VpcId --output text)
export NEW_SUBNET_2_1=$(aws ec2 create-subnet --vpc-id $NEW_VPC_2 --cidr-block 10.2.0.0/28 --availability-zone $(aws ec2 describe-availability-zones --region us-east-1 --query 'AvailabilityZones[0].ZoneName' --output text) --region us-east-1 --query Subnet.SubnetId --output text)
```

### P11-12 Undo P08-07: Route the parent ranges through the transit gateway for $NEW_VPC_1

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Removes the routes again.
- **Depends on:** P11-11

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 delete-route --route-table-id $rt --destination-cidr-block $dest --region us-east-1; done; done
```

Check:

```bash
aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query "length(RouteTables[].Routes[?TransitGatewayId=='$TGW_ID_US_EAST_1'][])" --output text
```

Expect: The check from P08-07 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-07.

```bash
for rt in $(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$NEW_VPC_1 --region us-east-1 --query 'RouteTables[].RouteTableId' --output text); do for dest in 10.0.0.0/16 10.16.0.0/16; do aws ec2 create-route --route-table-id $rt --destination-cidr-block $dest --transit-gateway-id $TGW_ID_US_EAST_1 --region us-east-1; done; done
```

### P11-13 Undo P08-06: Accept the attachment in the network account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Rejects the attachment.
- **Depends on:** P11-12

```bash
aws ec2 reject-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_1 --region us-east-1
```

Check:

```bash
test "$(aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_1 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text)" = "available" && echo OK-available
```

Expect: The check from P08-06 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-06.

```bash
aws ec2 accept-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_1 --region us-east-1 || true
```

### P11-14 Undo P08-05: Attach the new VPC to the transit gateway

- **Severity:** INFO. **About:** 10 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Traffic over the attachment stops.
- **Depends on:** P11-13

```bash
aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id $TGW_ATTACHMENT_1 --region us-east-1
```

Check:

```bash
aws ec2 describe-transit-gateway-vpc-attachments --transit-gateway-attachment-ids $TGW_ATTACHMENT_1 --region us-east-1 --query 'TransitGatewayVpcAttachments[0].State' --output text
```

Expect: The check from P08-05 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-05.

```bash
export TGW_ATTACHMENT_1=$(aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id $TGW_ID_US_EAST_1 --vpc-id $NEW_VPC_1 --subnet-ids $NEW_SUBNET_1_1 $NEW_SUBNET_1_2 --region us-east-1 --query TransitGatewayVpcAttachment.TransitGatewayAttachmentId --output text)
```

### P11-15 Undo P08-04: Share the transit gateway in us-east-1 with the account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** network-admin in Network Hub account (`666666666666`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Run in the same network account.
- **Depends on:** P11-14

```bash
aws ram disassociate-resource-share --resource-share-arn $TGW_SHARE_ARN_US_EAST_1 --principals 222222222222 --region us-east-1
```

Check:

```bash
aws ram get-resource-share-associations --association-type PRINCIPAL --principal 222222222222 --resource-share-arns $TGW_SHARE_ARN_US_EAST_1 --region us-east-1 --query 'resourceShareAssociations[].status' --output text
```

Expect: The check from P08-04 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-04.

```bash
aws ram associate-resource-share --resource-share-arn $TGW_SHARE_ARN_US_EAST_1 --principals 222222222222 --region us-east-1
```

### P11-16 Undo P08-02: Build a replacement for vpc-0aaa0000000000001 on 10.1.0.0/16

- **Severity:** INFO. **About:** 30 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`), Region `us-east-1`.
- **Why:** Only if the migration must stop. Safe while nothing runs in the new VPC.
- **Depends on:** P11-15

```bash
for s in $NEW_SUBNET_1_1 $NEW_SUBNET_1_2; do aws ec2 delete-subnet --subnet-id $s --region us-east-1; done
aws ec2 delete-vpc --vpc-id $NEW_VPC_1 --region us-east-1
```

Check:

```bash
aws ec2 describe-vpcs --vpc-ids $NEW_VPC_1 --region us-east-1 --query 'Vpcs[0].CidrBlock' --output text
```

Expect: The check from P08-02 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P08-02.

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

```bash
for r in us-east-1 us-east-2; do aws securityhub disassociate-members --region $r --account-ids 222222222222; aws securityhub delete-members --region $r --account-ids 222222222222; done
```

Check:

```bash
for r in us-east-1 us-east-2; do aws securityhub get-members --region $r --account-ids 222222222222 --query 'Members[0].MemberStatus' --output text; done
```

Expect: The check from P07-03 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P07-03.

```bash
for r in us-east-1 us-east-2; do aws securityhub create-members --region $r --account-details AccountId=222222222222,Email=$ACQUIRED_EMAIL; done
```

### P11-18 Undo P07-02: Enrol the account in GuardDuty

- **Severity:** INFO. **About:** 15 min.
- **Run as:** security-admin in Audit account (`333333333333`).
- **Why:** Only if the migration must stop. Run in the same administrator account.
- **Depends on:** P11-17

```bash
for r in us-east-1 us-east-2; do d=$(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text); aws guardduty disassociate-members --region $r --detector-id $d --account-ids 222222222222; aws guardduty delete-members --region $r --detector-id $d --account-ids 222222222222; done
```

Check:

```bash
for r in us-east-1 us-east-2; do d=$(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text); aws guardduty get-members --region $r --detector-id $d --account-ids 222222222222 --query 'Members[0].RelationshipStatus' --output text; done
```

Expect: The check from P07-02 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P07-02.

```bash
for r in us-east-1 us-east-2; do d=$(aws guardduty list-detectors --region $r --query 'DetectorIds[0]' --output text); aws guardduty create-members --region $r --detector-id $d --account-details AccountId=222222222222,Email=$ACQUIRED_EMAIL; done
```

### P11-19 Undo P05-01: Move the account to Root/Acquisitions

- **Severity:** INFO. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Only if the migration must stop. Moves the account back to the root. SCPs of the root apply again.
- **Depends on:** P11-18

```bash
aws organizations move-account --account-id 222222222222 --source-parent-id $TARGET_OU_ID --destination-parent-id r-ex01
```

Check:

```bash
test "$(aws organizations list-parents --child-id 222222222222 --query 'Parents[0].Id' --output text)" = "$TARGET_OU_ID" && echo OK-moved
```

Expect: The check from P05-01 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P05-01.

```bash
aws organizations move-account --account-id 222222222222 --source-parent-id r-ex01 --destination-parent-id $TARGET_OU_ID
```

### P11-20 Undo P04-01: Accept the invitation in the acquired account

- **Severity:** INFO. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Only if the migration must stop. Run by the management account (111111111111). The account must have a payment method and support plan of its own.
- **Depends on:** P11-19

```bash
aws organizations remove-account-from-organization --account-id 222222222222
```

Check:

```bash
test "$(aws organizations describe-organization --query Organization.MasterAccountId --output text)" = "111111111111" && echo OK-joined
```

Expect: The check from P04-01 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P04-01.

```bash
export HANDSHAKE_ID=$(aws organizations list-handshakes-for-account --query "Handshakes[?State=='OPEN' && Action=='INVITE'].Id | [0]" --output text)
aws organizations accept-handshake --handshake-id $HANDSHAKE_ID
```

### P11-21 Undo P03-03: Invite account 222222222222 to the organization

- **Severity:** INFO. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Only if the migration must stop. Works while the invitation is still OPEN.
- **Depends on:** P11-20

```bash
aws organizations cancel-handshake --handshake-id $HANDSHAKE_ID
```

Check:

```bash
aws organizations describe-handshake --handshake-id $HANDSHAKE_ID --query Handshake.State --output text
```

Expect: The check from P03-03 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P03-03.

```bash
export HANDSHAKE_ID=$(aws organizations invite-account-to-organization --target Id=222222222222,Type=ACCOUNT --notes 'AcquireKit migration' --query Handshake.Id --output text)
```

### P11-22 Undo P03-01: Create the OU Root/Acquisitions

- **Severity:** INFO. **About:** 5 min.
- **Run as:** management-account-admin in management account (`111111111111`).
- **Why:** Only if the migration must stop. Works only while the OU is empty. Delete inner OUs first if you created several.
- **Depends on:** P11-21

```bash
aws organizations delete-organizational-unit --organizational-unit-id $TARGET_OU_ID
```

Check:

```bash
aws organizations describe-organizational-unit --organizational-unit-id $TARGET_OU_ID --query OrganizationalUnit.Name --output text
```

Expect: The check from P03-01 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P03-01.

```bash
export TARGET_OU_ID=$(aws organizations create-organizational-unit --parent-id r-ex01 --name Acquisitions --query OrganizationalUnit.Id --output text)
```

### P11-23 Undo P01-08: Create the AWSControlTowerExecution role

- **Severity:** INFO. **About:** 5 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Only if the migration must stop. Do this only before enrolment. Control Tower keeps using the role afterwards.
- **Depends on:** P11-22

```bash
aws iam detach-role-policy --role-name AWSControlTowerExecution --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-role --role-name AWSControlTowerExecution
```

Check:

```bash
aws iam get-role --role-name AWSControlTowerExecution --query Role.Arn --output text
```

Expect: The check from P01-08 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P01-08.

```bash
aws iam create-role --role-name AWSControlTowerExecution --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:root"},"Action":"sts:AssumeRole"}]}'
aws iam attach-role-policy --role-name AWSControlTowerExecution --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

### P11-24 Undo P01-06: Delete the existing AWS Config recorders

- **Severity:** INFO. **About:** 15 min.
- **Run as:** acquired-account-admin in acquired account (`222222222222`).
- **Why:** Only if the migration must stop. Recreates the recorder and delivery channel from the saved files. Config history already delivered to S3 is not touched.
- **Depends on:** P11-23

```bash
aws configservice put-configuration-recorder --cli-input-json file://config-recorder-us-east-1.json --region us-east-1
aws configservice put-delivery-channel --cli-input-json file://config-channel-us-east-1.json --region us-east-1
aws configservice start-configuration-recorder --configuration-recorder-name default --region us-east-1
```

Check:

```bash
test "$(aws configservice describe-configuration-recorders --region us-east-1 --query 'length(ConfigurationRecorders)' --output text)" = "0" && echo OK-us-east-1
```

Expect: The check from P01-06 no longer shows the changed state (it fails or shows the old value).

Rollback: Re-run the commands of P01-06.

```bash
aws configservice stop-configuration-recorder --configuration-recorder-name default --region us-east-1
aws configservice delete-delivery-channel --delivery-channel-name "$(aws configservice describe-delivery-channels --region us-east-1 --query 'DeliveryChannels[0].name' --output text)"
aws configservice delete-configuration-recorder --configuration-recorder-name default --region us-east-1
```
