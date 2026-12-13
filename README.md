# Active Directory Attack Detection Lab

A home lab that simulates common Active Directory attacks and detects them with Splunk. Each detection has a scheduled alert, test evidence and documented limitations.

> **Lab only.** This lab enables RC4 and has no account lockout policy. Do not copy these settings to a real network. NAT alone does not isolate the VMs.

## Architecture

```mermaid
flowchart LR
    subgraph Attacks
        Kali["Kali<br/>.129<br/>(password spray,<br/>Kerberoasting)"]
    end
    subgraph Domain["lab.local"]
        DC01["DC01<br/>Windows Server 2025<br/>.10<br/>(group changes)"]
        CLIENT01["CLIENT01<br/>Windows 11 + Sysmon<br/>.20<br/>(encoded PowerShell)"]
    end
    Kali --> DC01
    CLIENT01 -->|domain member| DC01
    DC01 -->|"Security log<br/>Universal Forwarder<br/>TCP 9997"| Splunk["Splunk Enterprise<br/>.30"]
    CLIENT01 -->|"Security + Sysmon<br/>Universal Forwarder<br/>TCP 9997"| Splunk
    Splunk --> Alerts["5 scheduled alerts"]
```

All VMs run in VMware Workstation on a NAT network (192.168.255.0/24) on a 16 GB Windows 11 laptop. The physical host is not joined to the lab domain.

| Component | Details |
|---|---|
| Domain | `lab.local` (NetBIOS `LAB`), test users `user01` to `user10` |
| Service accounts | `svc_sql` (RC4 target), `svc_decoy` (honeypot) |
| Splunk | Enterprise 10.6.2.5, indexes `wineventlog` and `sysmon` |
| Forwarders | Splunk Universal Forwarder on DC01 and CLIENT01 |

## Detections

| Detection | MITRE ATT&CK | Data source | Severity |
|---|---|---|---|
| Password spray | T1110.003 | 4625, 4771 | High |
| RC4-based Kerberoasting | T1558.003 | 4769 | High |
| Honeypot SPN access | T1558.003 | 4769 | Critical |
| Privileged group change | T1098.007 | 4728, 4732, 4756 | Critical |
| Encoded PowerShell | T1059.001, T1027 | Sysmon 1 | High |

All alerts run every 5 minutes over the last 15 minutes, trigger on more than 0 results and are throttled for 15 minutes. The throttle can suppress a repeat of the same alert during that period. All queries are also in [detection-rules.md](docs/detection-rules.md).

## 1. Password spraying

**Attack** (from Kali):

```bash
nxc smb 192.168.255.10 -d lab.local -u users.txt -p '<password>' --continue-on-success
```

**Logic:** flag one source IP with failed NTLM (4625) or Kerberos (4771, code 0x18) logons for 5 or more distinct users in a sliding 10-minute window.

<details>
<summary>SPL query</summary>

```spl
index=wineventlog host=DC01 (EventCode=4625 OR (EventCode=4771 Failure_Code=0x18))
| rex "(?s)Account For Which Logon Failed:.*?Account Name:\s+(?<user>\S+)"
| rex "Source Network Address:\s+(?<src_ip>\S+)"
| eval user=lower(if(EventCode=4771, Account_Name, user))
| eval src_ip=replace(if(EventCode=4771, Client_Address, src_ip), "^::ffff:", "")
| sort 0 _time
| streamstats time_window=10m dc(user) as distinct_users count as failures values(user) as users by src_ip
| where distinct_users >= 5
| stats min(_time) as first_detected max(distinct_users) as distinct_users max(failures) as failures values(users) as users by src_ip
| convert ctime(first_detected)
```

</details>

**Results:** 3 accounts accepted the sprayed password and 7 failed. The rule returned one row for 192.168.255.129 with 7 distinct users. As a true-negative test, one failed logon each for 2 users produced 2 events and no results.

**Upgrade:** the first version checked only 4625 in fixed 10-minute bins. The query above adds Kerberos failures and a sliding window.

| Test (2026-12-12) | Result |
|---|---|
| Kerberos spray, 6 users | Detected by the search |
| Kerberos failures, 4 users | Counted 4, below the threshold |
| SMB spray, 6 users | Scheduled alert fired |

![Kerberos spray detected](screenshots/37-spray-kerberos-detected.png)

![Password spray alert](screenshots/06-scenario1-alert-fired.png)

[Full write-up](docs/scenario1-password-spraying.md)

## 2. RC4-based Kerberoasting

**Attack** (from Kali):

```bash
impacket-GetUserSPNs -dc-ip 192.168.255.10 lab.local/user01:<password> -request
```

**Logic:** RC4 (0x17) service ticket requests, excluding `krbtgt` and computer accounts.

<details>
<summary>SPL query</summary>

```spl
index=wineventlog EventCode=4769 Ticket_Encryption_Type=0x17
| where Service_Name!="krbtgt" AND NOT match(Service_Name, "\$$")
| table _time, Account_Name, Service_Name, Ticket_Encryption_Type, Client_Address
```

</details>

**Results:** the alert fired on `user01` requesting a ticket for `svc_sql`. An AES-256 ticket request did not match.

**Lab change:** the first attempt failed with `KDC_ERR_ETYPE_NOSUPP`. RC4 had to be enabled on `krbtgt`, a domain-wide weakening made only to demonstrate the attack. It was reverted on 2026-12-13; the same request from Kali then returned `KDC_ERR_ETYPE_NOSUPP` again ([screenshot](screenshots/41-krbtgt-reverted.png)).

[Full write-up](docs/scenario2-kerberoasting.md)

### Upgrade: honeypot SPN

The RC4 rule misses AES tickets. `svc_decoy` is an account with an SPN that no application uses, so a ticket request for it is suspicious whatever the encryption type.

<details>
<summary>SPL query</summary>

```spl
index=wineventlog EventCode=4769 Service_Name="svc_decoy"
| table _time, host, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

</details>

| Test | Result |
|---|---|
| 24-hour baseline | No requests for `svc_decoy` |
| `GetUserSPNs` from Kali | Detected (RC4), alert fired |
| Request with the decoy set to AES only | AES-256 ticket found, alert fired ([screenshot](screenshots/44-aes-alert-fired.png)) |

[Full write-up](docs/scenario2-upgrade-honeypot-spn.md)

## 3. Privileged group change

**Attack** (on DC01):

```powershell
Add-ADGroupMember -Identity "Domain Admins"     -Members user01   # 4728
Add-ADGroupMember -Identity "Administrators"    -Members user01   # 4732
Add-ADGroupMember -Identity "Enterprise Admins" -Members user01   # 4756
```

**Logic:** match the group by SID, so renaming a group does not evade the rule.

<details>
<summary>SPL query</summary>

```spl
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

</details>

**Results:** of 5 group additions, the rule returned the 3 privileged ones and excluded the 2 lab groups.

The first version covered only event 4728 and Domain Admins. It is now disabled.

![Privileged group alert results](screenshots/23-unified-alert-results.png)

[Full write-up](docs/scenario3-upgrade-privileged-group-change.md) | [First version](docs/scenario3-domain-admins.md)

## 4. Encoded PowerShell

**Attack** (on CLIENT01):

```powershell
powershell.exe -EncodedCommand JABhAD0AJwBoAGUAbABsAG8AJwA7AEUAYwBoACAAJABhAA==
```

**Logic:** PowerShell started with an encoded-command flag. The alert severity is High for every match.

<details>
<summary>SPL query</summary>

```spl
index=sysmon EventCode=1 Image="*powershell.exe" (CommandLine="*-EncodedCommand*" OR CommandLine="* -enc *" OR CommandLine="* -e *")
| rex field=CommandLine "(?i)-(?:EncodedCommand|enc|e)\s+(?<EncodedCmd>[A-Za-z0-9+/=]+)"
| eval EncodedLen=len(EncodedCmd)
| where NOT (host="CLIENT01" AND EncodedLen=180 AND EncodedCmd="RwBlAHQALQBQAFMARAByAGkAdgBlACAALQBQAFMAUAByAG8AdgBpAGQAZQByACAARgBpAGwAZQBTAHkAcwB0AGUAbQAgAHwAIABTAGUAbABlAGMAdAAtAE8AYgBqAGUAYwB0ACAATgBhAG0AZQAsACAAVQBzAGUAZAAsACAARgByAGUAZQA=")
| table _time, host, User, ParentImage, Image, EncodedLen, CommandLine
```

</details>

**False-positive tuning:** a legitimate admin script that uses an encoded command also triggered the rule. A narrow, host-specific exception was added: that exact command, on CLIENT01 only.

| | Results | What matched |
|---|---|---|
| Before exception | 2 | admin script and test attack |
| After exception | 1 | test attack only |

![After tuning](screenshots/36-s4-after-exception.png)

**Retest (2026-12-13):** the payload-length severity label was removed from the query. The scheduled alert then fired at 06:30:00 UTC on an encoded `whoami` ([screenshot](screenshots/46-ps-alert-fired.png)).

[Full write-up](docs/scenario4-encoded-powershell.md)

## Problems solved

| Problem | Cause and fix |
|---|---|
| Kerberoasting failed with `KDC_ERR_ETYPE_NOSUPP` although `svc_sql` allowed RC4 | `krbtgt` had no encryption types set, which left it AES-only on this build. RC4 was enabled on `krbtgt` for the lab and reverted after testing. |
| Group name was empty in 4756 events | The rule derives the group name from the SID instead. |
| Group SID position could shift in multi-value fields | The rule takes the last `Security_ID` value. |
| VMs lost gateway and DNS | Restarted the VMware NAT Service on the host. |

## Suggested triage

These are suggested first steps, not tested playbooks.

| Alert | First checks |
|---|---|
| Password spray | Identify the source IP. Look for successful logons (4624) from it and reset any affected passwords. |
| Kerberoasting / honeypot | Identify the requesting account and client. Rotate the target service account password. |
| Privileged group change | Confirm the change was approved. If not, remove the member and investigate the actor account. |
| Encoded PowerShell | Decode the payload. Check the user, parent process and what ran next. |

## Sigma rules

Portable versions of the detections are in [sigma/](sigma/). They convert to Splunk queries with `sigma-cli`, but have not been run against the lab data. They use standard Windows field names, which differ from the fields in this lab's plain-text events.

## Limitations

- **Password spray:** slow sprays that stay under 5 users per 10 minutes are missed. The scheduled alert was seen firing for SMB, not for a Kerberos-only spray.
- **Kerberoasting:** AES requests against real accounts are not detected. Legitimate requests for `svc_sql` also match, because it is RC4 only.
- **Honeypot:** an attacker who only targets real accounts never touches it.
- **Privileged groups:** nested membership is not caught, the group list is fixed and only additions are monitored.
- **Encoded PowerShell:** flag-based only, and anyone running the excepted command on CLIENT01 is ignored.
- **Lab setup:** no account lockout policy, DC01 forwarder runs as LocalSystem with the default certificate, RC4 enabled on `svc_sql`, and on `krbtgt` during testing only (reverted 2026-12-13).
- **Testing:** thresholds are lab-chosen and were not validated against production traffic.

## Future work

- Volume-based Kerberoasting detection that does not depend on encryption type
- Nested group membership detection
- Test the Sigma rules against XML-format events

## Setup notes

- [Splunk setup](docs/splunk-setup.md)
- [Forwarder setup](docs/forwarder-setup.md)

Lab passwords are deliberately weak, used only inside the VMs and replaced with placeholders here.
