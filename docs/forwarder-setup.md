# Splunk Universal Forwarder setup

Version: 10.6.2.5 x64 MSI. The SHA512 hash was compared and matched on DC01 and CLIENT01.

Receiver: 192.168.255.30:9997

## Configuration

| Host | Service account | Logs collected | Index |
|---|---|---|---|
| DC01 | LocalSystem | Security | wineventlog |
| CLIENT01 | NT SERVICE\SplunkForwarder | Security | wineventlog |
| CLIENT01 | NT SERVICE\SplunkForwarder | Microsoft-Windows-Sysmon/Operational | sysmon |

On CLIENT01 the virtual account was added to the local Event Log Readers group:

```powershell
Add-LocalGroupMember -Group "Event Log Readers" -Member "NT SERVICE\SplunkForwarder"
Restart-Service SplunkForwarder
```

## inputs.conf (CLIENT01, etc\system\local)

```ini
[WinEventLog://Security]
disabled = 0
index = wineventlog
renderXml = false

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = sysmon
renderXml = false
```

DC01 uses the Security section only.

## Verification (2026-12-09, last 60 minutes)

```spl
(index=wineventlog OR index=sysmon) (host=DC01 OR host=CLIENT01)
| stats count by host, index, source
```

| Host | Index | Events |
|---|---|---|
| CLIENT01 | sysmon | 1425 |
| CLIENT01 | wineventlog | 358 |
| DC01 | wineventlog | 1249 |

![Forwarders in Splunk](../screenshots/02-forwarders-in-splunk.png)

## Limitations

- The DC01 forwarder runs as LocalSystem.
- The DC01 forwarder uses the default Splunk certificate.
- The DC01 installer warned that non-administrators had write access to the install folder or its parent. The installed folder permissions showed only SYSTEM and Administrators. The cause of the warning is unknown.
