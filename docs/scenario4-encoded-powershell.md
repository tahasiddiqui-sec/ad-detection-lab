# Scenario 4: Encoded PowerShell Execution (T1059.001, T1027)

## Objective
Detect PowerShell invoked with an encoded (base64) command, a common technique for defense evasion and obscuring malicious one-liners.

## Prerequisite check
Confirmed Sysmon Event ID 1 (Process Creation) logging on CLIENT01 with CommandLine, ParentImage, Hashes, and User fields populated. Confirmed events reaching Splunk (index=sysmon, host=CLIENT01).

## Attack (simulated malicious use)
On CLIENT01:

powershell.exe -EncodedCommand JABhAD0AJwBoAGUAbABsAG8AJwA7AEUAYwBoACAAJABhAA==

(decodes to `$a='hello';Echo $a`)

## Raw Event
Sysmon Event ID 1, 2026-12-11 05:24:37 IST, CLIENT01:
- User: CLIENT01\labadmin
- Image / ParentImage: powershell.exe (self-parented, run interactively)
- CommandLine: `"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -EncodedCommand JABhAD0AJwBoAGUAbABsAG8AJwA7AEUAYwBoACAAJABhAA==`

Confirmed ingested into Splunk (index=sysmon).

## Detection SPL (base, pre-tuning)

index=sysmon EventCode=1 Image="powershell.exe" (CommandLine="-EncodedCommand*" OR CommandLine="* -enc " OR CommandLine=" -e *")
| table _time, host, User, ParentImage, Image, CommandLine


## False-Positive Tuning
A legitimate admin encoded command was run to test overlap:

$cmd = 'Get-PSDrive -PSProvider FileSystem | Select-Object Name, Used, Free'
$bytes = [System.Text.Encoding]::Unicode.GetBytes($cmd)
$encoded = [Convert]::ToBase64String($bytes)
powershell.exe -EncodedCommand $encoded

Result: both the attack simulation and the legitimate admin script triggered the base rule (2 events total). This is expected — encoded PowerShell is a technique signal (T1027, obfuscation), not inherently malicious by syntax alone, so the rule intentionally does not try to distinguish intent from the command line. Decoding the payload is left to analyst triage rather than the detection logic, since Splunk's eval has no native base64 decode function (`base64decode` is unsupported; decoding is done manually, e.g. via CyberChef or PowerShell, during investigation).

Tuning instead adds a coarse severity signal based on encoded payload length, since real malicious payloads (download cradles, in-memory loaders) are typically far longer than short admin one-liners:

## Tuned Detection SPL

index=sysmon EventCode=1 Image="powershell.exe" (CommandLine="-EncodedCommand*" OR CommandLine="* -enc " OR CommandLine=" -e *")
| rex field=CommandLine "(?i)-(?:EncodedCommand|enc|e)\s+(?<EncodedCmd>[A-Za-z0-9+/=]+)"
| eval EncodedLen=len(EncodedCmd)
| eval Severity=if(EncodedLen>200, "High", "Medium")
| table _time, host, User, ParentImage, Image, EncodedLen, Severity, CommandLine


### Before / After
- Before tuning: 2 events, no severity differentiation, no payload-length context.
- After tuning: 2 events, both correctly scored as Medium severity (EncodedLen 48 and 180, both under the 200-char High threshold). Confirms the threshold does not trip on short lab-scale test commands; a longer/real payload would be flagged High.

## Alert
"AD - Encoded PowerShell Execution (T1059.001 / T1027)"
- Schedule: cron `*/5 * * * *`, time range Last 15 minutes
- Trigger: Number of Results > 0, Trigger Once
- Throttle: 15 min
- Action: Add to Triggered Alerts, severity High, expires 24h, Private

## Confirmation
Re-ran a fresh encoded command (`$a="hello";Write-Output $a`) on CLIENT01. Alert fired at 2026-12-11 05:50:00 UTC, View Results showed both encoded PowerShell events (05:45:37 and 05:45:48 UTC) from CLIENT01, confirming the alert triggers correctly on live data.

## Limitations
- Detects use of `-EncodedCommand`/`-enc`/`-e` syntax only; does not decode payloads automatically.
- Does not catch obfuscation that avoids these flags (e.g. string concatenation, `IEX` download cradles without base64 encoding).
- Severity threshold (200 chars) is a lab heuristic, not a validated industry threshold.
- No true-negative test performed for this scenario (all encoded PowerShell is treated as worth alerting on, by design).

## False Positives
Any legitimate admin encoded script will also trigger this alert, by design — all encoded PowerShell is surfaced for review since legitimate business reasons to use `-EncodedCommand` are relatively uncommon and the technique is a known evasion signal.

## MITRE ATT&CK
- T1059.001 – Command and Scripting Interpreter: PowerShell
- T1027 – Obfuscated Files or Information