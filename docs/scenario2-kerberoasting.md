# Scenario 2: RC4-based Kerberoasting (T1558.003)

## Objective
Detect Kerberoasting — requesting a Kerberos service ticket (TGS) for an account with a Service Principal Name (SPN), then attempting to crack the ticket offline to recover the service account's password.

## Environment
- DC01 (192.168.255.10): Windows Server 2025 Eval, domain controller
- Kali (192.168.255.129): attacker machine, Impacket installed
- Target account: svc_sql, SPN `MSSQLSvc/sql01.lab.local:1433`, `msDS-SupportedEncryptionTypes = 4` (RC4 only, deliberate lab weakness)

## Prerequisite: audit policy
Confirmed "Kerberos Service Ticket Operations" auditing was already enabled (Success and Failure) via:

```
auditpol /get /subcategory:"Kerberos Service Ticket Operations"
```

This is required for Windows to log Event ID 4769.

## Attack command
Run from Kali, using any valid low-privilege domain account (user01) to enumerate and request a ticket for the SPN:

```
impacket-GetUserSPNs -dc-ip 192.168.255.10 lab.local/user01:<password> -request
```

## Issue encountered: RC4 ticket refused (KDC_ERR_ETYPE_NOSUPP)
The first attempt failed even though svc_sql was explicitly configured for RC4. Root cause investigation (documented for completeness):

1. Ruled out CVE-2026-20833 enforcement policy — no KDCSVC audit events (201-209) were present, and that mechanism only overrides accounts *without* an explicit `msDS-SupportedEncryptionTypes` value.
2. Ruled out GPO-level "Kerberos encryption types" registry restriction — not configured.
3. Ruled out stale Kerberos keys on svc_sql — reset its password to force key regeneration; no change.
4. Root cause found: **krbtgt** (the domain's internal ticket-signing account) had `msDS-SupportedEncryptionTypes = 0` (unset), which under this Windows Server 2025 build's Kerberos hardening defaults to AES-only. Since krbtgt is involved in issuing every ticket in the domain, this blocked RC4 tickets domain-wide, independent of svc_sql's own (correct) configuration.

**Fix applied (documented, deliberate lab change):**

```powershell
Set-ADUser -Identity krbtgt -KerberosEncryptionType RC4,AES128,AES256
```

This is a domain-wide change, broader than the original plan to scope RC4 only to svc_sql. It was necessary because krbtgt's encryption support is a prerequisite for RC4 Kerberoasting to be demonstrable at all on a 2026-patched Windows Server. In a production environment this would be a deliberate, reviewed security trade-off — here it reflects the Kerberos hardening timeline Microsoft shipped against CVE-2026-20833 (KB5073381).

## Raw event (4769)
Verified in the Windows Security event log on DC01, then confirmed ingested into Splunk (`index=wineventlog`):

| Field | Value |
|---|---|
| EventCode | 4769 |
| Account_Name | user01@LAB.LOCAL |
| Service_Name | svc_sql |
| Ticket_Encryption_Type | 0x17 (RC4-HMAC) |
| Client_Address | ::ffff:192.168.255.129 |
| ComputerName | DC01.lab.local |

See `screenshots/08-scenario2-raw-event.png`.

## Detection SPL

```spl
index=wineventlog EventCode=4769 Ticket_Encryption_Type=0x17
| where Service_Name!="krbtgt" AND NOT match(Service_Name, "\$$")
| table _time, Account_Name, Service_Name, Ticket_Encryption_Type, Client_Address
```

Excludes krbtgt and computer accounts (which end in `$`) to reduce noise from normal Kerberos operations.

## Alert
- Name: AD - Kerberoasting (T1558.003)
- Type: Scheduled, cron `*/5 * * * *`
- Time range: Last 15 minutes
- Trigger: Number of Results > 0
- Throttle: 15 minutes
- Action: Add to Triggered Alerts, severity High

## Verification
Attack re-run twice (11:48 AM and 11:58 AM IST / 06:18 and 06:28 UTC). Both detections appeared in a single scheduled alert firing at 06:30 UTC (both events fell within that run's 15-minute lookback). Confirmed via "View Results" on the triggered alert, showing both `user01@LAB.LOCAL` to `svc_sql` events from 192.168.255.129.

See `screenshots/07-scenario2-alert-fired.png`.

## MITRE ATT&CK
- T1558.003 - Steal or Forge Kerberos Tickets: Kerberoasting

## False positives / limitations
- Any legitimate account with RC4 explicitly enabled (e.g. legacy applications requiring NTLM/RC4 compatibility) will match this detection if its service ticket is requested — this is expected and typically rare in a modern environment, which is why RC4-encrypted 4769 events are a strong signal.
- This detection does not catch Kerberoasting against accounts configured for AES requested with AES — attackers requesting AES tickets instead of RC4 (less crackable, but possible) would not be flagged by this rule. A broader detection would also look for abnormal volumes of 4769 requests from a single source for many different SPNs in a short window, regardless of encryption type.
- krbtgt's RC4 support was enabled domain-wide to make this attack demonstrable; in production this would not be a routine change and should be reviewed against organizational Kerberos hardening policy. It has since been reverted (see below).

## True-negative test (2026-12-12)

**Goal:** confirm that an AES service ticket request does not match the RC4 rule.

**Test:** at about 06:15 UTC, CLIENT01 requested a service ticket for `svc_decoy`, temporarily set to AES128/AES256 only. The ticket was AES-256 (0x12).

**Result:** the RC4 rule (`Ticket_Encryption_Type=0x17`) did not return this request. The decoy account was then reverted to its original blank setting.

**Limitation:** `svc_sql` is configured for RC4 only, so any legitimate service ticket request for it would also trigger the rule.

Screenshots: 30-aes-ticket.png, 32-rc4-rule-misses-aes.png

## Revert of the krbtgt change (2026-12-13)

After testing, the RC4 setting was removed from `krbtgt` on DC01:

```powershell
Set-ADUser krbtgt -Clear msDS-SupportedEncryptionTypes
```

`msDS-SupportedEncryptionTypes` was 28 before and empty after. The same `GetUserSPNs` request from Kali then returned `KDC_ERR_ETYPE_NOSUPP` for both `svc_sql` and `svc_decoy`. The attack command above needs the `krbtgt` change to succeed again.

Screenshot: 41-krbtgt-reverted.png
