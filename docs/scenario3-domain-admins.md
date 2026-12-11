# Scenario 3: Domain Admins Addition (T1098.007)

## Objective
Detect when an account is added to the Domain Admins group, a high-value privilege escalation technique.

## Pre-check
On DC01 (elevated PowerShell):

auditpol /get /subcategory:"Security Group Management"

Result: Success and Failure (already enabled).

Snapshot taken: `pre-scenario3`.

## Attack
On DC01, 2026-12-10 19:37:39 IST:

Add-ADGroupMember -Identity "Domain Admins" -Members user01

Membership verified afterward: Administrator, user01.

## Raw Event
Event 4728, 19:37:45 IST (14:07:45 UTC):
- Subject: LAB\Administrator (SID -500)
- Member: CN=user01,OU=LabUsers,DC=lab,DC=local (SID -1101)
- Group: Domain Admins (SID -512)

Note: Splunk was stopped during the initial check; started via `sudo -u splunk /opt/splunk/bin/splunk start`. The forwarder delivered the queued event afterward with no data loss. In Splunk, 4728 fields are multi-value: `Account_Name` = [actor, member], `Security_ID` = [actor SID, member SID, group SID].

## Detection SPL
Matches Domain Admins by SID (-512), which survives a group rename:

index=wineventlog EventCode=4728 Security_ID="*-512"
| eval actor=mvindex(Account_Name,0), added_member=mvindex(Account_Name,1), group_sid=mvindex(Security_ID,2)
| where match(group_sid, "-512$")
| table _time, host, actor, added_member, Group_Name, group_sid


## True-Negative Test
Created `LabTestGroup` (Global, Security, OU=LabUsers) and added user02 (19:53:26 IST). Raw 4728 search returned 2 events; detection query returned only the Domain Admins event. Passed.

## Alert
"AD - Domain Admins Addition (T1098.007)"
- Schedule: cron `*/5 * * * *`, time range Last 15 minutes
- Trigger: Number of Results > 0, Trigger Once
- Throttle: 15 min
- Action: Add to Triggered Alerts, severity High, expires 24h, Private

## Re-run / Confirmation
Removed and re-added user01 (20:06:10 IST). New 4728 at 14:36:10 UTC. Alert fired on the 14:40 UTC scheduled run; View Results (window 14:25-14:40 UTC) showed the user01 row.

## Cleanup
- user01 removed from Domain Admins (only Administrator remains, verified).
- LabTestGroup deleted (confirmed via `Get-ADGroup` returning nothing).

## Limitations
- Only covers event 4728 (global security groups). Misses:
  - 4732 (built-in/domain-local groups, e.g. Administrators, S-1-5-32-544)
  - 4756 (universal groups, e.g. Enterprise Admins -519, Schema Admins -518)
- Nested group additions (adding a group to Domain Admins rather than a user) are not caught.
- Detection logic relies on `Account_Name`/`Security_ID` multi-value field ordering from Splunk's event parsing.

## False Positives
Legitimate admin changes to Domain Admins will also trigger this alert. Expected to be rare and high-value enough to warrant review every time, so no suppression is applied.

## MITRE ATT&CK
T1098.007 – Account Manipulation: Additional Local or Domain Groups

