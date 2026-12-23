# SOC Home Lab: Detecting SSH Brute Force in Splunk

## Overview

Built a hands-on SOC home lab in Splunk Enterprise to investigate SSH authentication logs and web server logs from Splunk's public Search Tutorial sample dataset (334,509 events).

This project focused on log analysis, brute-force detection, threshold tuning from the data's own distribution, incident triage, and honest documentation of limitations, including one hypothesis the data did not support. It is Phase 1 of 2. Phase 2 (planned) replaces the sample data with live logs from a virtual machine that I attack myself.

## Repository Contents

### Documentation
- [Detections and Searches](detections.md): every SPL search, copy-paste ready
- [Triage Note](triage-note.md): analyst write-up for the top attacking source

### Screenshots
- [images/](images/): numbered screenshots referenced in the walkthrough below

## Project Objectives

The goal of this project was to practice the first steps of a SOC analyst's workflow: get oriented in unfamiliar log data, find suspicious activity, decide how much activity is too much, investigate the top offender, and report what the evidence does and does not show.

## Key Areas Covered

- Log source inventory and sourcetype identification
- Failed SSH login analysis by source IP
- Threshold selection based on data distribution
- Separating normal behavior (internal users) from attack behavior (external sources)
- Detection of successful logins following repeated failures
- Hypothesis testing on web server logs
- Dashboard creation and saved reports
- Analyst-style triage note with evidence, assessment, and recommended actions

## Technical & Security Concepts Applied

- Log Analysis
- Brute-Force Detection
- Baselining & Threshold Tuning
- Alert Logic & False-Positive Reasoning
- Incident Triage & Investigation
- Hypothesis Testing
- IP Geolocation Context
- Security Dashboards
- Technical Documentation

## Tools & Standards

- Splunk Enterprise 10.6.1.1 on macOS
- SPL (Search Processing Language): rex, stats, eval, where, timechart, iplocation, cidrmatch
- MITRE ATT&CK: T1110 (Brute Force), T1078 (Valid Accounts)

## Results at a Glance

| # | Detection | What it looks for | Threshold | Result | ATT&CK |
|---|---|---|---|---|---|
| 1 | SSH brute force | Failed password attempts per source IP | 700 or more failures | 12 of 185 source IPs flagged, all external | T1110 |
| 2 | Success after failures | External IPs with failed logins followed by a successful one | 10 or more failures and at least 1 success | No external IP flagged | T1110, T1078 |
| 3 | Web scanning (hypothesis) | Clients with abnormal error volume or 404/403 share | None adopted | Not supported by the data | n/a |

## Dashboard

![Screenshot of the SOC Lab Overview dashboard with four panels](images/12-dashboard.png)

| Panel | What it shows | Why it matters |
|---|---|---|
| SSH brute force: sources of 700 or more failures | The 12 external IPs flagged by Detection 1, with failure counts and distinct usernames tried | This is the analyst's triage queue |
| Failed vs accepted SSH logins over time | Daily counts of failed and accepted logins | Failed logins outnumber accepted ones by roughly ten to one or more on every day shown, so the attack pressure is constant, not a one-day spike |
| Web traffic by status code | Count of web requests by HTTP status | Gives context for the web investigation: the large majority of requests succeed (200) |
| Failed logins by country | Geolocation of the sources of failed logins | The United States and China have the largest shares. IP geolocation is approximate and attackers use proxies, so this is context, not attribution |

## Walkthrough

### Step 1. Inventory the data

**Purpose:** Before writing any detection, find out what data exists and what Splunk named it.

```
index=* | stats count by index, sourcetype, source
```

**What I found:** 334,509 events in index `main`. The SSH logs are sourcetype `secure-2` (Splunk's auto-assigned name) from four log files (mailsv, www1, www2, www3). The web logs are `access_combined_wcookie` from three web servers. The rest is vendor sales data, which I did not use.

![Screenshot of the data inventory search results](images/01-data-inventory.png)

### Step 2. Measure failed SSH logins per source IP

**Purpose:** Establish how many failed logins exist and which sources produce them.

```
index=main sourcetype=secure-2 "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex "(?:invalid user |for )(?<user>\S+) from"
| stats count AS failures dc(user) AS users_tried BY src_ip
| sort - failures
```

`rex` extracts the source IP and the username from the raw log text. `stats` counts failures and distinct usernames per IP.

**What I found:** 90,084 failed-password events from 185 source IPs. The top source, 87.194.216.51, had 2,528 failures across 140 different usernames.

![Screenshot of failed logins per source IP, sorted by failures](images/02-failed-logins-per-ip.png)

### Step 3. Choose a threshold from the distribution

**Purpose:** Pick the cutoff based on what the data looks like, not a number I made up.

```
index=main sourcetype=secure-2 "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count AS failures BY src_ip
| stats count AS ips min(failures) median(failures) perc90(failures) max(failures)
```

**What I found:**

| IPs | Minimum | Median | 90th percentile | Maximum |
|---|---|---|---|---|
| 185 | 49 | 456 | 667.4 | 2,528 |

**Decision:** I set the threshold at 700 failures per source IP, just above the 90th percentile. The maximum (2,528) is nearly four times the 90th percentile, so the heaviest sources stand out. The lowest values in the data belong to internal hosts that behave like normal users (see Step 5), so 700 also sits well above any normal-looking source. This is a prioritization cutoff for this dataset, not a false-positive-optimized production rule.

![Screenshot of the distribution search results](images/03-threshold-distribution.png)

### Step 4. Detection 1: SSH brute force

**Purpose:** Flag the sources whose failure volume warrants investigation.

```
index=main sourcetype=secure-2 "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex "(?:invalid user |for )(?<user>\S+) from"
| stats count AS failures dc(user) AS users_tried BY src_ip
| where failures >= 700
| sort - failures
```

**What I found:** 12 of 185 source IPs (about 6.5%) were flagged, all external. Every flagged IP tried at least 96 distinct usernames, and 9 of the 12 tried 100 or more. Cycling through that many usernames is characteristic of dictionary-style password guessing (MITRE ATT&CK T1110). Saved as the Splunk report "Detection 1" (SSH Brute Force: 700 or more failures per source IP).

![Screenshot of the Detection 1 results showing the 12 flagged IPs](images/04-detection1-flagged.png)

### Step 5. Detection 2: did any attacker get in?

**Purpose:** Detection 1 finds attempts. This step checks whether any of them succeeded, which is what turns an annoyance into an incident.

First, find every IP with at least one successful login:

```
index=main sourcetype=secure-2 ("Failed password" OR "Accepted password")
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count(eval(searchmatch("Failed password"))) AS failures count(eval(searchmatch("Accepted password"))) AS successes BY src_ip
| where successes >= 1
| eval failure_pct=round(failures/(failures+successes)*100,1)
| sort - failures
```

**What I found:** Only three IPs have any successful logins, all internal (10.x): 10.3.10.46 (310 failures, 2,599 successes), 10.2.10.163 (127 and 1,261), and 10.1.10.172 (49 and 427). Their failure rates are 9.1% to 10.7%, consistent with ordinary users mistyping passwords. This is the lab's only baseline of normal behavior.

![Screenshot of the three IPs with successful logins and their failure percentages](images/05-detection2-context.png)

Then the detection itself, which looks for external IPs with repeated failures followed by a success:

```
index=main sourcetype=secure-2 ("Failed password" OR "Accepted password")
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count(eval(searchmatch("Failed password"))) AS failures count(eval(searchmatch("Accepted password"))) AS successes BY src_ip
| where failures >= 10 AND successes >= 1 AND NOT cidrmatch("10.0.0.0/8", src_ip)
```

**What I found:** No results. No external IP that failed repeatedly ever logged in. A search that returns nothing is a finding: none of the brute-force sources compromised an account in this dataset (T1110, T1078). Saved as the Splunk report "Detection 2" (SSH Success After Failures: external IPs), run over All time so the search covers all 94,371 failed and accepted password events (90,084 failed plus 4,287 accepted).

To confirm the exclusion works, I narrowed the range from `10.0.0.0/8` (every 10.x address) to `10.0.0.0/24` (only 10.0.0.x), which no longer covered the internal hosts, and the three internal IPs reappeared. I chose 10 failures as a starting point above normal mistyping. Because no external IP has a successful login, the result is the same for any failure threshold in this dataset.

![Screenshot of the Detection 2 search returning no results](images/06-detection2-rule.png)

### Step 6. Investigate the top source

**Purpose:** An analyst investigates, not only detects. I took the highest-volume source and gathered the facts for a triage note.

```
index=main sourcetype=secure-2 "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex "(?:invalid user |for )(?<user>\S+) from"
| where src_ip="87.194.216.51"
| stats count AS failures dc(user) AS users_tried min(_time) AS first_seen max(_time) AS last_seen values(source) AS log_sources
| convert ctime(first_seen) ctime(last_seen)
```

```
index=main sourcetype=secure-2 "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex "(?:invalid user |for )(?<user>\S+) from"
| where src_ip="87.194.216.51"
| stats count BY user
| sort - count
| head 10
```

**What I found:** 2,528 failures from 140 usernames between 11/05/2026 01:51:48 and 11/12/2026 01:51:51 (the dataset's timestamps), about one week. The most-tried usernames were root (107), operator (78), mail (67), db (63), and mailman (59), followed by email, daemon, system, sys, and admin. These are the privileged and default account names a dictionary attack tries first. The full write-up is in [triage-note.md](triage-note.md).

![Screenshot of the top source summary: failures, usernames tried, first and last seen](images/07-triage-summary.png)

![Screenshot of the top source's most-tried usernames](images/08-triage-usernames.png)

### Step 7. Detection 3: testing a web scanning hypothesis (not adopted)

**Purpose:** Check whether the web logs contain scanning behavior. I started with the assumption that clients with the most errors might be scanners, and tested it.

Test A, error rate per client (status 400 or above):

```
index=main sourcetype=access_combined_wcookie
| stats count AS requests count(eval(status>=400)) AS errors BY clientip
| eval error_rate=round(errors/requests*100,1)
| stats min(error_rate) median(error_rate) perc90(error_rate) max(error_rate)
```

Test B, share of requests that were 404 or 403, the signature of probing for pages that do not exist:

```
index=main sourcetype=access_combined_wcookie
| stats count AS requests count(eval(status=404 OR status=403)) AS nf_count BY clientip
| eval nf_rate=round(nf_count/requests*100,1)
| stats min(nf_rate) median(nf_rate) perc90(nf_rate) max(nf_rate)
```

Test C, status breakdown for the two clients with the most errors:

```
index=main sourcetype=access_combined_wcookie clientip="87.194.216.51"
| stats count by status
| sort - count
```

**What I found:**

| Measure | Minimum | Median | 90th percentile | Maximum |
|---|---|---|---|---|
| Error rate per client | 5.4% | 13.4% | 16.6% | 20.9% |
| 404/403 share per client | 0.0% | 2.5% | 4.2% | 6.2% |

The two highest-error clients (87.194.216.51 with 2,852 requests and 378 errors, and 211.166.11.101 with 2,079 requests and 259 errors) had error rates of about 13% and 12%, right at the median. Only 12% to 15% of their errors were 404s, and about a third were 5xx server errors, which a client does not cause.

**Conclusion:** Error counts track traffic volume, not abnormal behavior, and no client approaches the mostly-404 pattern automated scanning produces. I did not create an alert, and I did not map this to T1595. A production rule would also weigh distinct paths requested and request rate against a real baseline.

![Screenshot of the error-rate distribution](images/09-web-error-rate.png)

![Screenshot of the 404/403 share distribution](images/10-web-404-share.png)

![Screenshot of the status-code breakdown for top client 87.194.216.51](images/11-web-status-top-clients.png)

![Screenshot of the status-code breakdown for second top client 211.166.11.101](images/11b-web-status-second-client.png)

### Step 8. Dashboard and saved reports

**Purpose:** Put the findings where an analyst would use them: a dashboard for situational awareness and saved reports for the detections.

I built the SOC Lab Overview dashboard (shown above) from four saved searches, and saved Detection 1 and Detection 2 as Splunk reports. The SPL for every panel is in [detections.md](detections.md).

![Screenshot of the Splunk Reports page showing the two saved detections](images/13-saved-reports.png)

## Triage Note Summary

Source 87.194.216.51 made 2,528 failed SSH logins over about a week using 140 usernames and never logged in successfully. The pattern is consistent with automated dictionary-style password guessing (T1110), with no evidence of compromise in this dataset. Recommended actions: block the source at the perimeter, rate-limit SSH or deploy fail2ban, disable password authentication in favor of keys, and check other hosts for the same source. Full note: [triage-note.md](triage-note.md).

## Limitations

- **Sample data, not live traffic.** Thresholds are tuned to this dataset's distribution and are not production-ready. Splunk's tutorial timestamps are shifted, so the dates reflect the sample, not real events.
- **Counts over the whole dataset, not time windows.** Detection 1 counts all failures per IP. A production rule should count failures per time window (for example, per 10 minutes), which is the plan for Phase 2.
- **Thin baseline.** Only three internal hosts show normal behavior, so there is little data for measuring false positives.
- **Internal hosts are excluded from Detection 2.** The rule skips all 10.x addresses to remove normal user behavior, so it would not catch a compromised internal host.
- **Password logins only.** The searches match "Failed password" and "Accepted password" and miss key-based authentication.
- **Approximate geolocation.** Country data comes from IP geolocation, which is imprecise and can be masked by proxies.

## Phase 2 (Planned, Not Started)

1. Build an Ubuntu Server virtual machine and forward its authentication logs to Splunk.
2. Run a simulated SSH brute-force attack from my own machine against my own VM.
3. Replace the all-time threshold with a rate-based detection (failures per 10 minutes) and an alert.
4. Tune it against a real baseline of normal logins, then document the false-positive reasoning.

## Reproduce It

1. Install Splunk Enterprise and load Splunk's Search Tutorial sample data (tutorialdata.zip).
2. Set the time range to All time.
3. Run the searches in [detections.md](detections.md). If your SSH sourcetype is not named `secure-2`, substitute yours.

## My Contributions

This was an individual project. I installed and configured Splunk, loaded and inventoried the sample data, wrote every search, chose the thresholds from the data's distribution, tested and rejected the web scanning hypothesis, built the dashboard and saved reports, investigated the top source, and wrote the triage note and this documentation.

Sampuran Gill. USC, B.A. Intelligence and Cyber Operations. CompTIA Security+.
