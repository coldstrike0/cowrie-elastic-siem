# Cowrie Hunting Queries (Elastic / Kibana)

Queries for Cowrie honeypot data shipped by Filebeat into Elasticsearch (`filebeat-*`), with Cowrie fields under `cowrie.*` and the attacker IP copied to `source.ip`.

This page has two parts:

- **ES|QL hunting queries** (the numbered sections below) — in Discover, switch to ES|QL mode and paste these into the query editor, replacing the default starter query (e.g. `FROM filebeat-* | LIMIT 10`).
- **KQL quick filters** (the table at the end) — paste these into the "Filter using KQL" bar.

Set the time picker wide enough to cover your data (e.g. "Last 1 year").

---

## ES|QL Hunting Queries

### 1. Overview

**Daily activity: events and unique attackers**
```sql
FROM filebeat-*
| EVAL day = DATE_TRUNC(1 day, @timestamp)
| STATS events = COUNT(*), attackers = COUNT_DISTINCT(source.ip) BY day
| SORT day
```

**Event type breakdown**
```sql
FROM filebeat-*
| STATS events = COUNT(*) BY cowrie.eventid
| SORT events DESC
```

**Top attacking IPs**
```sql
FROM filebeat-*
| WHERE cowrie.eventid == "cowrie.session.connect"
| STATS sessions = COUNT(*) BY source.ip
| SORT sessions DESC
| LIMIT 20
```

**SSH vs Telnet**
```sql
FROM filebeat-*
| WHERE cowrie.eventid == "cowrie.session.connect"
| STATS sessions = COUNT(*) BY cowrie.protocol
```

---

### 2. Credential Access (T1110)

**Top username/password pairs**
```sql
FROM filebeat-*
| WHERE cowrie.eventid IN ("cowrie.login.failed", "cowrie.login.success")
| STATS attempts = COUNT(*) BY cowrie.username, cowrie.password
| SORT attempts DESC
| LIMIT 25
```

**Brute force: >20 failed logins from one IP in 5 minutes**
```sql
FROM filebeat-*
| WHERE cowrie.eventid == "cowrie.login.failed"
| EVAL window = DATE_TRUNC(5 minutes, @timestamp)
| STATS attempts = COUNT(*), usernames = COUNT_DISTINCT(cowrie.username) BY source.ip, window
| WHERE attempts > 20
| SORT attempts DESC
```

**Credential spraying: one password tried by many IPs**
```sql
FROM filebeat-*
| WHERE cowrie.eventid == "cowrie.login.failed"
| STATS attackers = COUNT_DISTINCT(source.ip) BY cowrie.password
| SORT attackers DESC
| LIMIT 20
```

---

### 3. Execution and Commands

**Most common commands, ranked by distinct attackers (botnet playbooks)**
```sql
FROM filebeat-*
| WHERE cowrie.eventid == "cowrie.command.input"
| STATS runs = COUNT(*), attackers = COUNT_DISTINCT(source.ip) BY cowrie.input
| SORT attackers DESC
| LIMIT 25
```

**Mirai-style busybox checks**
```sql
FROM filebeat-*
| WHERE cowrie.input LIKE "*/bin/busybox*"
| STATS runs = COUNT(*), attackers = COUNT_DISTINCT(source.ip) BY cowrie.input
| SORT attackers DESC
```

**Discovery: architecture / system recon (T1082)**
```sql
FROM filebeat-*
| WHERE cowrie.input LIKE "*uname*" OR cowrie.input LIKE "*cpuinfo*" OR cowrie.input LIKE "*nproc*"
| STATS runs = COUNT(*) BY cowrie.input
| SORT runs DESC
```

---

### 4. Ingress Tool Transfer (T1105)

**Downloaded files with hashes (pivot to VirusTotal / MalwareBazaar)**
```sql
FROM filebeat-*
| WHERE cowrie.eventid == "cowrie.session.file_download"
| KEEP @timestamp, source.ip, cowrie.url, cowrie.shasum
| SORT @timestamp DESC
```

**Download commands**
```sql
FROM filebeat-*
| WHERE cowrie.input LIKE "*wget*" OR cowrie.input LIKE "*curl*" OR cowrie.input LIKE "*tftp*"
| KEEP @timestamp, source.ip, cowrie.session, cowrie.input
| SORT @timestamp DESC
```

**Successful login followed by a download in the same session**
```sql
FROM filebeat-*
| WHERE cowrie.eventid IN ("cowrie.login.success", "cowrie.session.file_download")
| STATS events = VALUES(cowrie.eventid), urls = VALUES(cowrie.url), ip = VALUES(source.ip) BY cowrie.session
| WHERE MV_COUNT(events) == 2
```

---

### 5. Persistence and Defense Evasion

**authorized_keys and cron activity, broad hunt (T1098.004, T1053.003)**: includes reads as well as writes; see Rule 1 for the tuned key-implant logic
```sql
FROM filebeat-*
| WHERE cowrie.input LIKE "*authorized_keys*" OR cowrie.input LIKE "*crontab*" OR cowrie.input LIKE "*cron.d*"
| KEEP @timestamp, source.ip, cowrie.session, cowrie.input
| SORT @timestamp DESC
```

**Covering tracks (T1070)**
```sql
FROM filebeat-*
| WHERE cowrie.input LIKE "*history -c*" OR cowrie.input LIKE "*HISTFILE*" OR cowrie.input LIKE "*rm -rf*"
| KEEP @timestamp, source.ip, cowrie.input
| SORT @timestamp DESC
```

**Cryptominers**
```sql
FROM filebeat-*
| WHERE cowrie.input LIKE "*xmrig*" OR cowrie.input LIKE "*stratum*" OR cowrie.input LIKE "*miner*"
| KEEP @timestamp, source.ip, cowrie.input
```

**Proxy/tunnel abuse (T1090)**
```sql
FROM filebeat-*
| WHERE cowrie.eventid == "cowrie.direct-tcpip.request"
| STATS attempts = COUNT(*) BY source.ip, cowrie.dst_ip, cowrie.dst_port
| SORT attempts DESC
```

---

### 6. Attacker Tooling

**SSH client versions (libssh, Go, paramiko...)**
```sql
FROM filebeat-*
| WHERE cowrie.eventid == "cowrie.client.version"
| STATS sessions = COUNT(*), attackers = COUNT_DISTINCT(source.ip) BY cowrie.version
| SORT sessions DESC
```

**HASSH client fingerprints**
```sql
FROM filebeat-*
| WHERE cowrie.eventid == "cowrie.client.kex"
| STATS attackers = COUNT_DISTINCT(source.ip) BY cowrie.hassh
| SORT attackers DESC
| LIMIT 15
```

---

### 7. Session Reconstruction

Replace the session ID with one from a query above:
```sql
FROM filebeat-*
| WHERE cowrie.session == "525f0080350a"
| KEEP @timestamp, cowrie.eventid, cowrie.username, cowrie.password, cowrie.input, cowrie.url
| SORT @timestamp ASC
```

---

## KQL Quick Filters

These go in the **"Filter using KQL"** bar, not the ES|QL editor.

| Purpose | KQL |
|---|---|
| Successful logins | `cowrie.eventid : "cowrie.login.success"` |
| File downloads | `cowrie.eventid : "cowrie.session.file_download"` |
| Download commands | `cowrie.input : (*wget* or *curl* or *tftp*)` |
| chmod before execution | `cowrie.input : *chmod*` |
| Mirai busybox | `cowrie.input : */bin/busybox*` |
| SSH key implant (writes a key) | `cowrie.input : *authorized_keys* and cowrie.input : (*ssh-rsa* or *ssh-ed25519* or *ecdsa-sha2*)` |
| Any authorized_keys access (incl. reads) | `cowrie.input : *authorized_keys*` |
| Cron persistence | `cowrie.input : (*crontab* or *cron.d*)` |
| Telnet only | `cowrie.protocol : "telnet"` |
| Exclude LAN/test traffic | `not source.ip : 192.168.0.0/16` |

Notes: wildcards are case-sensitive on keyword fields; pin a filter to keep it across searches.
