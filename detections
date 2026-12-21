# Detections and Searches

## Overview

Every search used in the SOC home lab, in the order it appears in the README walkthrough. All searches use the time range **All time** against Splunk's Search Tutorial sample data. The SSH logs are sourcetype `secure-2` (Splunk's auto-assigned name) and the web logs are `access_combined_wcookie`. If your sourcetypes are named differently, substitute yours.

## Data Inventory

```
index=* | stats count by index, sourcetype, source
```

## Detection 1: SSH Brute Force (700 or More Failures per Source IP)

Distribution used to choose the threshold:

```
index=main sourcetype=secure-2 "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count AS failures BY src_ip
| stats count AS ips min(failures) median(failures) perc90(failures) max(failures)
```

Detection (saved as the Splunk report "Detection 1"):

```
index=main sourcetype=secure-2 "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex "(?:invalid user |for )(?<user>\S+) from"
| stats count AS failures dc(user) AS users_tried BY src_ip
| where failures >= 700
| sort - failures
```

## Detection 2: Success After Failures (External IPs)

Context, every IP with at least one successful login:

```
index=main sourcetype=secure-2 ("Failed password" OR "Accepted password")
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count(eval(searchmatch("Failed password"))) AS failures count(eval(searchmatch("Accepted password"))) AS successes BY src_ip
| where successes >= 1
| eval failure_pct=round(failures/(failures+successes)*100,1)
| sort - failures
```

Detection (saved as the Splunk report "Detection 2", time range All time):

```
index=main sourcetype=secure-2 ("Failed password" OR "Accepted password")
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count(eval(searchmatch("Failed password"))) AS failures count(eval(searchmatch("Accepted password"))) AS successes BY src_ip
| where failures >= 10 AND successes >= 1 AND NOT cidrmatch("10.0.0.0/8", src_ip)
```

`10.0.0.0/8` covers every 10.x address, which removes the internal hosts that behave like normal users.

## Triage: Top Source 87.194.216.51

Summary:

```
index=main sourcetype=secure-2 "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex "(?:invalid user |for )(?<user>\S+) from"
| where src_ip="87.194.216.51"
| stats count AS failures dc(user) AS users_tried min(_time) AS first_seen max(_time) AS last_seen values(source) AS log_sources
| convert ctime(first_seen) ctime(last_seen)
```

Most-tried usernames:

```
index=main sourcetype=secure-2 "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex "(?:invalid user |for )(?<user>\S+) from"
| where src_ip="87.194.216.51"
| stats count BY user
| sort - count
| head 10
```

## Detection 3: Web Scanning Hypothesis (Not Adopted)

Error rate per client:

```
index=main sourcetype=access_combined_wcookie
| stats count AS requests count(eval(status>=400)) AS errors BY clientip
| eval error_rate=round(errors/requests*100,1)
| stats min(error_rate) median(error_rate) perc90(error_rate) max(error_rate)
```

404/403 share per client:

```
index=main sourcetype=access_combined_wcookie
| stats count AS requests count(eval(status=404 OR status=403)) AS nf_count BY clientip
| eval nf_rate=round(nf_count/requests*100,1)
| stats min(nf_rate) median(nf_rate) perc90(nf_rate) max(nf_rate)
```

Status breakdown for a single client (run once per client):

```
index=main sourcetype=access_combined_wcookie clientip="87.194.216.51"
| stats count by status
| sort - count
```

## Dashboard Panels (SOC Lab Overview)

Panel 1, SSH brute force sources (table): the Detection 1 search above.

Panel 2, failed vs accepted logins over time (line chart):

```
index=main sourcetype=secure-2 ("Failed password" OR "Accepted password")
| eval outcome=if(searchmatch("Accepted password"),"Accepted","Failed")
| timechart span=1d count BY outcome
```

Panel 3, web traffic by status code (bar chart):

```
index=main sourcetype=access_combined_wcookie
| stats count BY status
| sort - count
```

Panel 4, failed logins by country:

```
index=main sourcetype=secure-2 "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| iplocation src_ip
| stats count BY Country
| sort - count
| head 10
```
