# Scenario 4: Encoded PowerShell Execution (T1059.001, T1027)

## Objective
Detect PowerShell invoked with an encoded (base64) command, a common technique for defense evasion and obscuring malicious one-liners.

## Prerequisite check
Confirmed Sysmon Event ID 1 (Process Creation) logging on CLIENT01 with CommandLine, ParentImage, Hashes, and User fields populated. Confirmed events reaching Splunk (index=sysmon, host=CLIENT01).

## Attack (simulated malicious use)
On CLIENT01:

```
powershell.exe -EncodedCommand JABhAD0AJwBoAGUAbABsAG8AJwA7AEUAYwBoACAAJABhAA==
```

(decodes to `$a='hello';Echo $a`)

## Raw Event
Sysmon Event ID 1, 2026-12-11 05:24:37 IST, CLIENT01:
- User: CLIENT01\labadmin
- Image / ParentImage: powershell.exe (self-parented, run interactively)
- CommandLine: `"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -EncodedCommand JABhAD0AJwBoAGUAbABsAG8AJwA7AEUAYwBoACAAJABhAA==`

Confirmed ingested into Splunk (index=sysmon).

## Detection SPL (base, pre-tuning)

```
index=sysmon EventCode=1 Image="*powershell.exe" (CommandLine="*-EncodedCommand*" OR CommandLine="* -enc *" OR CommandLine="* -e *")
| table _time, host, User, ParentImage, Image, CommandLine
```

## False-Positive Tuning
A legitimate admin encoded command was run to test overlap:

```powershell
$cmd = 'Get-PSDrive -PSProvider FileSystem | Select-Object Name, Used, Free'
$bytes = [System.Text.Encoding]::Unicode.GetBytes($cmd)
$encoded = [Convert]::ToBase64String($bytes)
powershell.exe -EncodedCommand $encoded
```

Both the attack simulation and the legitimate admin script triggered the base rule, because the command-line syntax alone does not show intent. Payloads are decoded manually during triage (CyberChef or PowerShell).

Tuning uses a narrow, host-specific exception for the known admin script: host CLIENT01, payload length 180, exact base64 string.

An earlier version also labelled severity by payload length (over 200 characters = High). It was removed on 2026-12-13 because it did not reduce results: both test payloads (48 and 180 characters) were scored Medium.

## Tuned Detection SPL

```
index=sysmon EventCode=1 Image="*powershell.exe" (CommandLine="*-EncodedCommand*" OR CommandLine="* -enc *" OR CommandLine="* -e *")
| rex field=CommandLine "(?i)-(?:EncodedCommand|enc|e)\s+(?<EncodedCmd>[A-Za-z0-9+/=]+)"
| eval EncodedLen=len(EncodedCmd)
| where NOT (host="CLIENT01" AND EncodedLen=180 AND EncodedCmd="RwBlAHQALQBQAFMARAByAGkAdgBlACAALQBQAFMAUAByAG8AdgBpAGQAZQByACAARgBpAGwAZQBTAHkAcwB0AGUAbQAgAHwAIABTAGUAbABlAGMAdAAtAE8AYgBqAGUAYwB0ACAATgBhAG0AZQAsACAAVQBzAGUAZAAsACAARgByAGUAZQA=")
| table _time, host, User, ParentImage, Image, EncodedLen, CommandLine
```

### Before / After
Test events on 2026-12-12: admin script at 07:15:25 UTC, test attack at 07:15:45 UTC.

| | Results | What matched |
|---|---|---|
| Before exception | 2 | admin script and test attack |
| After exception | 1 | test attack only (48-character payload) |

Screenshots: `35-s4-before-exception.png`, `36-s4-after-exception.png`.

## Alert
"AD - Encoded PowerShell Execution (T1059.001 / T1027)"
- Schedule: cron `*/5 * * * *`, time range Last 15 minutes
- Trigger: Number of Results > 0, Trigger Once
- Throttle: 15 min
- Action: Add to Triggered Alerts, severity High, expires 24h, Private

## Confirmation
Before the exception was added, a fresh encoded command (`$a="hello";Write-Output $a`) was run on CLIENT01. The alert fired at 2026-12-11 05:50:00 UTC, and View Results showed both encoded PowerShell events (05:45:37 and 05:45:48 UTC).

### Retest after removing the severity label (2026-12-13)
An encoded `whoami` was run on CLIENT01 as `lab\user01` (06:27:34 UTC). The scheduled alert fired at 06:30:00 UTC and its results showed that event (16-character payload).

Screenshots: `45-ps-alert-results.png`, `46-ps-alert-fired.png`.

## Limitations
- Detects `-EncodedCommand`/`-enc`/`-e` syntax only; does not decode payloads automatically.
- Does not catch obfuscation that avoids these flags (e.g. string concatenation, `IEX` download cradles without base64 encoding).
- The exception ignores anyone who runs that exact command on CLIENT01.

## False Positives
Other legitimate encoded admin scripts will still trigger this alert. They are surfaced for review, and each exception should be exact and limited to one host.

## MITRE ATT&CK
- T1059.001 - Command and Scripting Interpreter: PowerShell
- T1027 - Obfuscated Files or Information
