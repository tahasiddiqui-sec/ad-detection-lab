# Scenario 2 Upgrade: Honeypot SPN (T1558.003)

## Why
The Kerberoasting rule matches only RC4 tickets (0x17), so it misses AES tickets.
A decoy service account that no application uses lets us alert on any ticket
request for it, whatever the encryption type.

## Setup (DC01, 2026-12-12)
- Account `svc_decoy` in `OU=LabUsers`, description "SQL backup service account"
- SPN `MSSQLSvc/sqlbak01.lab.local:1433`
- Random 32-character password, never recorded
- `msDS-SupportedEncryptionTypes` left blank

## Detection
```
index=wineventlog EventCode=4769 Service_Name="svc_decoy"
| table _time, host, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```
Alert `AD - Honeypot SPN Access (T1558.003)`: cron `*/5 * * * *`, last 15 minutes,
results > 0, trigger once, throttle 15 minutes, severity Critical.

## Test results (times in UTC)
| Test | Result |
|---|---|
| Baseline, last 24 hours before the attack | 4769 only for `DC01$` (29) and `krbtgt` (2), none for `svc_decoy` |
| `impacket-GetUserSPNs` from Kali (.129), 05:46:25 | Detected, RC4 (0x17) |
| Alert | Fired 06:00:01, Critical |
| `klist get` from CLIENT01 (.20), 06:11:41 | RC4 (0x17) ticket |
| `klist get` from CLIENT01 with decoy set to AES only, about 06:15 | AES-256 ticket, found by the honeypot search (0x12) |
| RC4 Kerberoasting search, 05:19 to 06:19 | 5 RC4 events, AES request not included |

For the AES test, `svc_decoy` was temporarily set to AES128,AES256 and then cleared
back to blank (verified).

## AES alert retest (2026-12-13)
`svc_decoy` was set to AES only, and `klist get` from CLIENT01 as `lab\user01` at 06:01:12 UTC returned an AES-256 ticket. The search found it (0x12) and the scheduled alert fired at 06:05:01 UTC. The account setting was then cleared back to blank (verified).

## Limitations
- An attacker who targets only real accounts never touches the decoy.
- AES ticket requests against real accounts such as `svc_sql` are still not detected.
- A careful attacker may spot the decoy (new password date, never logged on).
- AES was tested with a normal Windows request and a temporary account change,
  not with an attack tool requesting AES.
- Any tool that requests tickets for every SPN will trigger the alert, including
  authorised scans.
- The baseline covers only 24 hours of a small lab.

## Evidence
Screenshots 24-32 and 42-44.
