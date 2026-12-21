# Triage Note: Persistent SSH Password Guessing from 87.194.216.51

## Overview

An analyst-style write-up for the highest-volume source found by Detection 1 in the SOC home lab.

- **Dataset:** Splunk Search Tutorial sample data (timestamps as shown in the dataset)
- **Related detections:** Detection 1 (SSH brute force), Detection 2 (success after failures)

## Summary

One external IP, 87.194.216.51, generated 2,528 failed SSH password logins between 11/05/2026 01:51:48 and 11/12/2026 01:51:51, a span of about one week, against these log sources:
- tutorialdata.zip:./mailsv/secure.log
- tutorialdata.zip:./www1/secure.log
- tutorialdata.zip:./www2/secure.log
- tutorialdata.zip:./www3/secure.log.

## Evidence

- 2,528 failed logins using 140 distinct usernames
- Most-tried usernames: root (107), operator (78), mail (67), db (63), mailman (59)
- Zero successful logins from this IP (confirmed in Detection 2: only three internal 10.x addresses have any successful logins)

## Assessment

Consistent with automated dictionary-style password guessing (MITRE ATT&CK T1110). The username list leans on privileged and default account names. Persistent but unsuccessful. No evidence of compromise in this dataset.

## Recommended Actions

1. Block the source IP at the perimeter.
2. Rate-limit SSH attempts or deploy fail2ban.
3. Disable password authentication in favor of key-based login.
4. Check other hosts and logs for the same source.
5. Alert on any successful login from this IP in the future.
