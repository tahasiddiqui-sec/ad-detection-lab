# Splunk detection rules

All alerts run every 5 minutes over the last 15 minutes, trigger when results are greater than 0, and are throttled for 15 minutes. The throttle can suppress a repeat of the same alert during that period.

## AD - Password Spray (T1110.003) - High

```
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

Sliding 10-minute window over NTLM (4625) and Kerberos (4771, code 0x18) failures. Known gap: slow sprays below the threshold.

## AD - Kerberoasting (T1558.003) - High

```
index=wineventlog EventCode=4769 Ticket_Encryption_Type=0x17
| where Service_Name!="krbtgt" AND NOT match(Service_Name, "\$$")
| table _time, Account_Name, Service_Name, Ticket_Encryption_Type, Client_Address
```

## AD - Honeypot SPN Access (T1558.003) - Critical

```
index=wineventlog EventCode=4769 Service_Name="svc_decoy"
| table _time, host, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

## AD - Privileged Group Change (T1098.007) - Critical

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

## AD - Encoded PowerShell Execution (T1059.001 / T1027) - High

```
index=sysmon EventCode=1 Image="*powershell.exe" (CommandLine="*-EncodedCommand*" OR CommandLine="* -enc *" OR CommandLine="* -e *")
| rex field=CommandLine "(?i)-(?:EncodedCommand|enc|e)\s+(?<EncodedCmd>[A-Za-z0-9+/=]+)"
| eval EncodedLen=len(EncodedCmd)
| where NOT (host="CLIENT01" AND EncodedLen=180 AND EncodedCmd="RwBlAHQALQBQAFMARAByAGkAdgBlACAALQBQAFMAUAByAG8AdgBpAGQAZQByACAARgBpAGwAZQBTAHkAcwB0AGUAbQAgAHwAIABTAGUAbABlAGMAdAAtAE8AYgBqAGUAYwB0ACAATgBhAG0AZQAsACAAVQBzAGUAZAAsACAARgByAGUAZQA=")
| table _time, host, User, ParentImage, Image, EncodedLen, CommandLine
```
