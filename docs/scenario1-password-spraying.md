# Scenario 1: Password Spraying (T1110.003)

## Attack
Tool: NetExec (nxc), run from Kali (192.168.255.129) against DC01 (192.168.255.10).

    nxc smb 192.168.255.10 -d lab.local -u users.txt -p '<REDACTED>' --continue-on-success

users.txt: user01-user10 (10 test accounts in OU LabUsers).

Pre-checks before running:
- Account lockout threshold: 0 (disabled for this test)
- All 10 test accounts enabled
- Logon auditing (Success and Failure) enabled on DC01
- DC01 system time verified correct

## Result
- 3 accounts (user01-user03) succeeded with the sprayed password.
- 7 accounts (user04-user10) failed (wrong password).
- Several NETBIOS connection timeouts observed from Kali; cause not determined, did not affect detection.

## Raw Event (sample, user04)
- EventCode: 4625
- Logon type: 3 (network)
- Status: 0xC000006D
- Sub status: 0xC000006A
- Source Network Address: 192.168.255.129

## Detection SPL (first version)

    index=wineventlog host=DC01 EventCode=4625
    | rex "(?s)Account For Which Logon Failed:.*?Account Name:\s+(?<user>\S+)"
    | rex "Source Network Address:\s+(?<src_ip>\S+)"
    | bin _time span=10m
    | stats dc(user) as distinct_users count as failures values(user) as users by _time, src_ip
    | where distinct_users >= 5

## Alert Configuration
- Title: AD - Password Spray (T1110.003)
- Type: Scheduled, cron `*/5 * * * *`
- Search time range: Last 15 minutes
- Trigger: Number of Results > 0, Once
- Throttle: 15 minutes
- Action: Add to Triggered Alerts, severity High

## Confirmed Firing
Re-ran the attack on 2026-12-10. Splunk scheduler ran the saved search and
returned one row: src_ip 192.168.255.129, distinct_users=7, failures=7,
users user04-user10, at 2026-12-10 05:20:00 (Splunk time, UTC).
See screenshots/06-scenario1-alert-fired.png.

## MITRE ATT&CK
T1110.003 - Brute Force: Password Spraying

## False Positives / Limitations
- Fixed 10-minute bins: a spray that straddles a bin boundary could be split
  and missed by the >=5 threshold.
- Threshold of 5 distinct users in 10 minutes is a lab-chosen value, not
  independently validated against normal traffic.
- Detects only NTLM/4625-based spraying. Kerberos-based spraying logs 4771
  instead and is not covered by this rule.
- Cause of NETBIOS connection timeouts during the attack is unknown; did not
  appear to affect event logging.

## True-negative test, first version (2026-12-12)

**Goal:** confirm that failed logons below the threshold do not match the rule.

**Test:** at about 06:39:40 UTC, from Kali (192.168.255.129), one failed SMB logon each for `user04` and `user05` using a wrong password. Both returned `NT_STATUS_LOGON_FAILURE`.

**Result:**
- Both 4625 events reached Splunk.
- The alert search (Last 15 minutes) processed 2 events and returned no results (threshold: 5 distinct users).

**Scope:** this tests 2 users only, not the boundary case of 4.

Screenshots: 33-s1-tn-failures.png, 34-s1-tn-no-alert.png

## Upgrade: Kerberos and sliding window (2026-12-12)

The two limitations above (fixed bins, 4625 only) are addressed by the current rule. Times are IST.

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

**Kerberos spray (about 22:17):** `impacket-getTGT` from Kali with a wrong password for `user01` to `user06` logged six 4771 events. The new search returned 192.168.255.129 with 6 users and 6 failures.

**Below threshold (about 22:23):** the same for `user01` to `user04`. With the `where` line removed to show the count, the result was 4 users and 4 failures, so the rule does not match.

**Scheduled alert (22:40):** after saving the new query, the SMB spray (`nxc`, 6 users) was run twice, the second time with `--smb-timeout 15`. The alert fired and returned 6 users and 12 failures. In the first run Kali reported timeouts for 5 of 6 attempts; the total of 12 indicates DC01 still logged them.

The alert was not separately checked against a Kerberos-only spray.

Screenshots: 37-spray-kerberos-detected.png, 38-spray-4-users-below-threshold.png, 39-spray-smb-alert-fired.png, 40-spray-smb-alert-results.png
