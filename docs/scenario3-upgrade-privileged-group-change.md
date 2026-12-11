# Scenario 3 Upgrade: Unified Privileged Group Change Detection (T1098.007)

## Why this upgrade
The original Scenario 3 rule only watched event 4728 (member added to a **global** group) and only matched Domain Admins (`-512`). It missed:
- **4732**: member added to a **built-in / domain-local** group (e.g. Administrators `S-1-5-32-544`)
- **4756**: member added to a **universal** group (e.g. Enterprise Admins `-519`, Schema Admins `-518`)

This rule covers all three event IDs and a list of privileged groups, matched by SID so renaming a group does not evade it. It replaces the original "AD - Domain Admins Addition" alert, which is now disabled to avoid duplicate alerts.

## MITRE ATT&CK
- **T1098.007** Account Manipulation: Additional Local or Domain Groups (Persistence, Privilege Escalation)

## Privileged groups covered

| Group | SID | Event when added |
|---|---|---|
| Domain Admins | `S-1-5-21-<domain>-512` | 4728 |
| Schema Admins | `S-1-5-21-<domain>-518` | 4756 |
| Enterprise Admins | `S-1-5-21-<domain>-519` | 4756 |
| Group Policy Creator Owners | `S-1-5-21-<domain>-520` | 4728 |
| Administrators | `S-1-5-32-544` | 4732 |
| Account Operators | `S-1-5-32-548` | 4732 |
| Server Operators | `S-1-5-32-549` | 4732 |
| Print Operators | `S-1-5-32-550` | 4732 |
| Backup Operators | `S-1-5-32-551` | 4732 |

## Test (DC01, 2026-12-11 13:56:34-13:56:37 UTC)
Audit policy verified: Security Group Management = Success and Failure.

Privileged adds (should alert):
```powershell
Add-ADGroupMember -Identity "Domain Admins"     -Members user01   # 4728
Add-ADGroupMember -Identity "Administrators"    -Members user01   # 4732
Add-ADGroupMember -Identity "Enterprise Admins" -Members user01   # 4756
```

Non-privileged adds (true-negative, should NOT alert):
```powershell
New-ADGroup -Name "LabLocalGroup"     -GroupScope DomainLocal -GroupCategory Security -Path "OU=LabUsers,DC=lab,DC=local"
New-ADGroup -Name "LabUniversalGroup" -GroupScope Universal   -GroupCategory Security -Path "OU=LabUsers,DC=lab,DC=local"
Add-ADGroupMember -Identity "LabLocalGroup"     -Members user02   # 4732
Add-ADGroupMember -Identity "LabUniversalGroup" -Members user02   # 4756
```

## Field observations (from real events)
- In all three event IDs, `Security_ID` is multi-value: actor SID, member SID, group SID. The **group SID is always the last value**, so the rule uses `mvindex(Security_ID,-1)`. This is safer than a fixed position in case duplicate SIDs collapse (e.g. an admin adding themselves).
- `Group_Name` was **empty for 4756 events** in this setup, so the rule does not depend on it. The group name is derived from the SID instead.
- `Account_Name` is multi-value: actor, then member (member appears as a DN).

## Raw search (all group adds)
```
index=wineventlog EventCode IN (4728,4732,4756)
| eval actor=mvindex(Account_Name,0), member=mvindex(Account_Name,1), group_sid=mvindex(Security_ID,2)
| table _time, EventCode, actor, member, Group_Name, Security_ID, group_sid
```
Result: **5 events** (3 privileged, 2 lab groups).

## Detection SPL
```
index=wineventlog EventCode IN (4728,4732,4756)
| eval actor=mvindex(Account_Name,0), added_member=mvindex(Account_Name,1), group_sid=mvindex(Security_ID,-1)
| eval priv_group=case(
    group_sid="S-1-5-32-544", "Administrators",
    group_sid="S-1-5-32-548", "Account Operators",
    group_sid="S-1-5-32-549", "Server Operators",
    group_sid="S-1-5-32-550", "Print Operators",
    group_sid="S-1-5-32-551", "Backup Operators",
    match(group_sid, "^S-1-5-21-.+-512$"), "Domain Admins",
    match(group_sid, "^S-1-5-21-.+-518$"), "Schema Admins",
    match(group_sid, "^S-1-5-21-.+-519$"), "Enterprise Admins",
    match(group_sid, "^S-1-5-21-.+-520$"), "Group Policy Creator Owners")
| where isnotnull(priv_group)
| eval severity=if(in(priv_group, "Domain Admins", "Enterprise Admins", "Schema Admins"), "Critical", "High")
| table _time, host, EventCode, actor, added_member, priv_group, group_sid, severity
```
Result: **3 events**: Enterprise Admins (4756, Critical), Administrators (4732, High), Domain Admins (4728, Critical).
**True negative passed:** LabLocalGroup and LabUniversalGroup were excluded.

## Alert
"AD - Privileged Group Change (T1098.007)": cron `*/5 * * * *`, Last 15 minutes, Number of Results > 0, Trigger Once, throttle 15 min, Add to Triggered Alerts severity **Critical**, expires 24 h, Private.

**Confirmed firing** at 2026-12-11 14:10:01 UTC on the real test events; View Results showed the 3 privileged adds.

The original "AD - Domain Admins Addition (T1098.007)" alert was **disabled** (superseded; kept in the Scenario 3 doc as the first version).

## Cleanup (verified)
user01 removed from Domain Admins, Administrators and Enterprise Admins; LabLocalGroup and LabUniversalGroup deleted. `Get-ADGroup -Filter 'Name -like "Lab*Group"'` returned nothing.

## False positives
Legitimate administrator changes to privileged groups. These are rare and high-value, so they should still be reviewed. In production, correlate with change tickets or an approved-admin allowlist.

## Limitations
- **Nested membership not caught:** adding a user to a non-privileged group that is itself a member of a privileged group produces an event for the non-privileged group only.
- Group list is fixed. Groups such as DnsAdmins (variable RID), Key Admins (`-526`) and Enterprise Key Admins (`-527`) are not included.
- Only additions are monitored. Removals (4729/4733/4757) and changes via other paths (e.g. AdminSDHolder/ACL abuse) are out of scope.
- Relies on the group SID being the last `Security_ID` value (verified for 4728, 4732 and 4756 in this lab).

## Screenshots
- `19-unified-attack.png`: DC01 test commands, audit policy, timestamps, membership
- `20-unified-all-group-adds.png`: raw search, 5 events
- `21-unified-detection.png`: detection, 3 events (true negative visible)
- `22-unified-alert-fired.png`: Triggered Alerts, Critical, 14:10:01 UTC
- `23-unified-alert-results.png`: alert results, 3 rows
