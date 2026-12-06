# Active Directory Attack Detection Lab

A home lab that simulates common Active Directory attacks and detects them with Splunk. Status: **in progress** (Day 1 of 5 complete: domain controller built).

## Scope

| # | Attack | MITRE ATT&CK | Key event |
|---|---|---|---|
| 1 | Password spraying | T1110.003 | 4625 on the DC |
| 2 | Kerberoasting | T1558.003 | 4769 (RC4, 0x17) |
| 3 | Domain Admins addition | T1098.007 | 4728 |
| 4 | Encoded PowerShell | T1059.001, T1027 | Sysmon event 1 |

Each scenario will include the attack command, raw event, SPL query, alert, MITRE ID, false positives and a screenshot. Encoded PowerShell will also include a false-positive tuning exercise with before and after alert counts.

## Lab environment

All VMs run in VMware Workstation on an isolated NAT network (192.168.255.0/24). The physical host is not joined to the lab domain.

| VM | Role | Status |
|---|---|---|
| DC01 | Windows Server 2025 Standard Evaluation (build 10.0.26100), domain controller, 192.168.255.10 | Built and verified |
| CLIENT01 | Windows 11 Enterprise evaluation, domain client | Not started |
| Splunk | Splunk Enterprise on Ubuntu Server 24.04 | Not started |
| Kali | Attacker | Existing VM, not yet used for this lab |

## Domain configuration (verified on DC01)

- Domain `lab.local`, NetBIOS `LAB`, functional level Windows2025Domain.
- DC01 is the global catalog and runs DNS, with a forwarder to 192.168.255.2.
- Account lockout threshold is 0 (accounts never lock). This is the default, not a hardened setting.
- OU `LabUsers` holds `user01` to `user10` and the service account `svc_sql` (SPN `MSSQLSvc/sql01.lab.local:1433`).
- RC4 is allowed on `svc_sql` only, so Kerberoasting produces RC4 tickets. This is a deliberate exception because recent updates restrict RC4 by default. Whether DC01 actually issues RC4 tickets is not yet tested.
- Audit policy enabled: Logon, Kerberos Authentication Service, Kerberos Service Ticket Operations, Security Group Management, User Account Management, Process Creation with command line.

Lab credentials are deliberately weak and live only inside the VMs. They are not stored in this repository.

## Progress

- [x] Day 1: DC01 installed, promoted, users and service account created, audit policy enabled
- [ ] Day 2: CLIENT01 domain join, Sysmon
- [ ] Day 3: Splunk, Universal Forwarders, password spraying
- [ ] Day 4: Kerberoasting, Domain Admins addition
- [ ] Day 5: Encoded PowerShell, tuning exercise, final write-up
