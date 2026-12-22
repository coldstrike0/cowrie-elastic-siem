# Honeypot SIEM Pipeline - Cowrie → Filebeat → Elastic Stack

A home-lab SIEM built on real attacker traffic. I run a DShield/Cowrie honeypot on a Raspberry Pi that ships its SSH and Telnet logs to an isolated Elasticsearch/Kibana VM, where I hunt with ES|QL, build dashboards, and write ATT&CK-mapped detection rules.

| | |
|---|---|
| **Events analyzed** | 4.4M+ |
| **Attacker sessions** | 900K+ |
| **Unique attacker IPs** | 28K+ |
| **Collection period** | Jun 17 – Dec 18, 2026 (gap ~Oct 21 – Dec 11, see [Lessons Learned](#lessons-learned)) |
| **Stack** | Cowrie (DShield) · Filebeat 9.6 · Elasticsearch 9.6 · Kibana 9.6 · Ubuntu Server 24.04 |
| **Skills shown** | Log shipping, SIEM administration, ES\|QL & KQL hunting, dashboarding, detection engineering, MITRE ATT&CK mapping, alert triage, threat intel attribution |

![Threat Overview dashboard](screenshots/dashboard-overview.png)

---

## Architecture

```mermaid
flowchart LR
    A[Internet attackers] -->|SSH / Telnet| B["Raspberry Pi 5<br/>DShield + Cowrie honeypot"]
    B -->|reports| D[SANS ISC / DShield]
    B -->|"Filebeat over TLS<br/>(pinned CA, scoped API key)"| C["Ubuntu Server VM<br/>Elasticsearch + Kibana"]
    E[Admin workstation] -->|"Kibana :5601 / SSH"| C
```

| Component | Role |
|---|---|
| **Sensor** | Raspberry Pi 5 running the DShield honeypot (Cowrie for SSH/Telnet). Setup documented in [docs/dshield-sensor-setup.md](docs/dshield-sensor-setup.md). |
| **Shipper** | Filebeat installed natively on the Pi; tails `cowrie.json*`, parses NDJSON, maps the attacker IP to ECS `source.ip`. |
| **SIEM** | Elasticsearch + Kibana on an Ubuntu Server VM on my workstation, isolated from the sensor. |

### Security decisions

The sensor is internet-facing by design, so the pipeline assumes it could be compromised:

- **SIEM off the honeypot.** Elasticsearch and Kibana run on a separate VM, not on the sensor. A compromised honeypot doesn't jeopardize the SIEM.
- **TLS with certificate pinning.** Filebeat trusts only the Elasticsearch CA fingerprint generated at install (`ssl.ca_trusted_fingerprint`).
- **Least-privilege API key.** Filebeat authenticates with an API key scoped to write-only on `filebeat-*`; it cannot read or delete SIEM data, or manage cluster settings. Stored in the Filebeat keystore, not in plain text. See [Authentication & key security](#authentication--key-security).
- **Host firewall (ufw), default-deny inbound.** Elasticsearch (9200) accepts only the sensor; Kibana (5601) and SSH accept only my admin workstation.
- **Secure enrollment.** Kibana joined Elasticsearch with a short-lived enrollment token and verification code, and runs under a service-account token rather than the `elastic` superuser.

Build notes: [docs/elastic-build.md](docs/elastic-build.md) · Sanitized config: [config/filebeat.example.yml](config/filebeat.example.yml)

### Authentication & key security

The sensor runs Filebeat, so the API key it uses to authenticate to Elasticsearch has to live on the sensor. That's my internet-facing honeypot, the box most likely to get compromised. So I limited the key's permissions.
 
```mermaid
flowchart TD
    K["Keystore on Pi<br/>ES_API_KEY, obfuscated at rest"] --> F["Filebeat<br/>reads key, ships events"]
    F -->|"TLS 1.3, CA-pinned<br/>Authorization: ApiKey"| V["Elasticsearch on VM<br/>validates the API key"]
    V --> R["Scoped role applied<br/>write-only to filebeat-*<br/>no read, no delete, no cluster management"]
```
 
The key lives in the Filebeat keystore, not in `filebeat.yml` (which only references `${ES_API_KEY}`). But the keystore just obfuscates it; root on the sensor could still read it. The protection is the key's scope, not secrecy:
 
- **Write-only.** The key can only write to `filebeat-*` (`create_doc`, `auto_configure`, `view_index_metadata`). It can't read or delete data, or reach another index.
- **No cluster management.** Cluster access is limited to `monitor`, `read_ilm`, `read_pipeline`. It can't change templates, ILM, or pipelines.
- **Setup privileges removed after install.** The key briefly held `manage_index_templates`, `manage_ilm`, and `manage_ingest_pipelines` to build its templates on first run, then I dropped all three.
 
Sensor hardening is covered in [docs/dshield-sensor-setup.md](docs/dshield-sensor-setup.md): administrative SSH is restricted to a single admin host, after I caught a broad 192.168.0.0/16 allow rule the installer had left open.

---

## Data Pipeline

- **Live:** Filebeat tails the active Cowrie log and its daily rotations, using content fingerprinting so rotation never causes duplicates.
- **Backfill:** Four months of history came from the sensor's own backup job, which copies the log directory every three days. Because each backup holds about eight days of rotated files, every day appeared in two or three backups. I staged exactly one copy of each daily file with **hard links** (no extra disk space), giving 124 unique days (2.3 GB), and ingested them through a second Filebeat input tagged `backfill: true`.
- **Validation:** A daily-count query confirmed continuous coverage. A duplicate check showed the only duplicates came from within the same source file (Cowrie logging chained commands in the same microsecond), so they're real attacker behaviour, not ingestion errors.
---

## Hunting

Hunting queries are in [queries/cowrie-hunting-queries.md](queries/cowrie-hunting-queries.md), grouped by ATT&CK tactic. Highlights from the data:

**Most attempted credentials**

| Username | Password | Attempts |
|---|---|---|
| 345gs5662d34 | 345gs5662d34 | 4,682 |
| admin | admin | 3,963 |
| root | 3245gs5662d34 | 2,128 |
| support | support | 1,868 |
| root | 123456 | 1,508 |

**Most common commands, by distinct attacker IPs**
 
| Command | Attacker IPs |
|---|---|
| `cd ~; chattr -ia .ssh; lockr -ia .ssh` | 1,716 |
| `cd ~ && rm -rf .ssh && mkdir .ssh && echo "ssh-rsa … mdrfckr" >> .ssh/authorized_keys …` | 1,713 |
| `uname -a` | 1,696 |
| `cat /proc/cpuinfo \| grep name \| wc -l` | 1,620 |
| `rm -rf /tmp/secure.sh; … pkill -9 secure.sh; … echo > /etc/hosts.deny` | 1,604 |
| `crontab -l` | 1,602 |
 
Counts that tight mean one automated playbook, not individual operators. The commands themselves (the `mdrfckr` key, the competitor cleanup) are the Outlaw playbook, which the case study breaks down below.

## Detection Rules

Both rules are Kibana Security custom query rules on `filebeat-*`, running every 5 minutes. Exports are in [detections/](detections/).

### Rule 1 - SSH Authorized Keys Modification (High · T1098.004)

```
cowrie.eventid : "cowrie.command.input"
and cowrie.input : *authorized_keys*
and cowrie.input : (*ssh-rsa* or *ssh-ed25519* or *ecdsa-sha2*)
and not source.ip : 192.168.0.0/16
```

- **Why behaviour-based:** matching only the Outlaw `mdrfckr` string would catch one botnet until it changes a comment. Matching "a public key is written into `authorized_keys`" catches Outlaw and any copycat.
- **Tuning:** the first version matched any mention of `authorized_keys`, and fired on a credential-harvesting bot that only *read* the file. Requiring a public-key string separates persistence (T1098.004) from credential theft (T1552), which now goes to Rule 2.
- **Validation:** 2,264 matching events across all history, consistent with the dashboard's 2,258 runs of the Outlaw command. A manual run over Oct 1–2 produced 27 alerts from 27 distinct IPs, and **independently flagged session `e55e78e9cff1`, which I had already triaged by hand** (see below).
- Each alert includes an investigation guide (session reconstruction steps and IOCs to record).

![Rule 1 alerts](screenshots/alert-ssh-key-rule.png)

### Rule 2 - Network Device Credential File Harvesting (High · T1003.008, T1552.001)

```
cowrie.eventid : "cowrie.command.input"
and cowrie.input : (*/etc/shadow* or *chap-secrets* or *pap-secrets* or *wpa_supplicant*)
and not source.ip : 192.168.0.0/16
```

Detects attempts to read router-specific secrets: account hashes, ISP PPPoE credentials, and Wi-Fi keys. Written in response to the [emerging activity](#emerging-activity---iotbot-router-survey-dec-18-2026) below.

### Detection notes

- **Alert time vs. event time.** An alert's `@timestamp` is when the rule fired; `kibana.alert.original_time` is when the attack happened. Triage timelines use the original time.
- **Coverage over volume.** I deliberately didn't enable Elastic's prebuilt rule library. Those rules expect ECS endpoint and cloud data (`process.name`, `event.category`…) that Cowrie doesn't produce, so enabling them would only add load. They're the plan for the Windows phase (see [Roadmap](#roadmap)).

---

## Case Study - Outlaw ("mdrfckr") Botnet

The botnet behind the top commands is a well-documented campaign. Its persistence key was first tied to the Outlaw / Dota family by Trend Micro in 2018 ([SANS ISC](https://isc.sans.edu/diary/32986)), and it is described as a Perl-based cryptomining botnet that spreads through weak SSH credentials ([Kaspersky](https://securelist.com/outlaw-botnet/116444/), [Elastic Security Labs](https://www.elastic.co/security-labs/outlaw-linux-malware)). Every step below matches that public reporting.

### Sample alert triage

> **Alert:** Cowrie - SSH Authorized Keys Modification (High)
> **Session:** `e55e78e9cff1` · **Source:** 170.106.177.204 · **Date:** Oct 1, 2026
>
> **Summary:** The attacker authenticated, removed immutable attributes from `.ssh`, replaced `authorized_keys` with the Outlaw "mdrfckr" key, changed the root password to lock out the owner, killed competing malware, then ran extensive hardware reconnaissance. No external payload was fetched in this session.
>
> **Classification:** True positive, known Outlaw botnet persistence playbook.
>
> **IOCs:** 170.106.177.204 · key comment `mdrfckr` · root password set to `BDCBuoEQI4US` · `authorized_keys` SHA-256 `a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2` (matches the hash published by [SANS ISC](https://isc.sans.edu/diary/32986), unchanged since 2018)

### Playbook mapped to ATT&CK

| Step | Commands | Technique |
|---|---|---|
| Disarm file protection | `chattr -ia .ssh; lockr -ia .ssh` | T1222.002 File and Directory Permissions Modification |
| Persistence | Wipe `.ssh`, plant `mdrfckr` key, `chmod -R go= ~/.ssh` | T1098.004 SSH Authorized Keys |
| Lock out the owner | `echo "root:BDCBuoEQI4US" \| chpasswd` | T1098 Account Manipulation · T1531 Account Access Removal |
| Remove competitors | Kill `secure.sh` / `auth.sh`, empty `/etc/hosts.deny` | T1562 Impair Defenses |
| Profile the host | `cpuinfo`, `lscpu`, `free -m`, `df -h`, `uname`, `whoami`, `w`, `top`, `crontab -l` | T1082 · T1033 · T1057 |

The session planted access and profiled CPU, RAM and disk, but downloaded nothing: a scout stage that assesses whether a host is worth deploying a miner to later.

Cowrie records shell redirections (`echo … > file`) as `file_download` events with a hash of the written file. That's how the planted key file was captured, and it explains a second hash in these sessions, `01ba4719…546b`: the SHA-256 of a single newline, written by `echo > /etc/hosts.deny`. Hashing before submitting to VirusTotal avoids chasing artifacts like this.

---

## Emerging Activity - IOTBOT Router Survey (Dec 18, 2026)

On Dec 18, a burst of 31 sessions from 4 IPs over about four hours, across both SSH and Telnet, ran a scripted router survey that tags every step with IOTBOT_* output markers. It verifies a real shell with a random-suffix canary, checks the CPU architecture and available download tools, harvests router credentials (`/etc/shadow`, PPP secrets, `wpa_supplicant.conf`, OpenWrt `/etc/config/*`), then downloads a 64 KB `speedtest.bin` from its own host (`2.26.252.218`), measures it and deletes it: a connectivity test, not a payload drop. I couldn't attribute it to a named family. It was absent from Jun 17 – Oct 18 and Dec 11–17; the collection gap means earlier activity can't be ruled out.

**Detection lesson:** Cowrie logged the download command but never performed the download, because its emulated shell doesn't execute this kind of conditional logic. Rule 2 keys on command intent rather than download events, so it catches this campaign even when nothing gets downloaded. A download-based rule would miss it.

---

## Lessons Learned
 
- **Silent sensor failure.** The sensor stopped logging around Oct 21 after a DHCP change gave the Pi a new IP, so the router's DMZ setting no longer pointed at it. It went unnoticed until the SIEM build. Fixed with a DHCP reservation; this outage is the gap in the timeline.
- **Scoped keys need testing.** Filebeat's first connection failed with a 403: the scoped API key lacked `create_index` for explicit data stream creation. It recovered through the `auto_configure` privilege on first write, but the key's permissions are now documented precisely.
- **Overlapping backups inflate counts.** Overlapping backups would have doubled or tripled the totals without the dedup staging step, and the duplicate analysis confirmed the final numbers.
- **Backtesting rules.** Running Rule 1 against four months of data exposed a false match that live testing would have taken weeks to surface.
- **Timezone mismatch.** Cowrie on this sensor wrote local time (America/Edmonton) with a UTC `Z` label, so events landed about 7 hours early in Elasticsearch. Dashboards looked fine, but scheduled rules, which only search the last few minutes, never saw live events. Confirmed by comparing `date -u` with the newest log line, and fixed with `timezone: 'America/Edmonton'` on Filebeat's timestamp processor. Historical data still carries the offset.
- **Sensor blind spots.** A medium-interaction honeypot records intent but doesn't execute complex shell logic, so later stages of some campaigns are invisible.

## Limitations

- **All honeypot traffic is malicious.** This project doesn't exercise the core SOC skill of separating malicious activity from normal noise or tuning false positives in benign data. The Windows phase addresses that.
- **Single node.** No high availability or scaling, so cluster health shows yellow (no replicas).
- **Free tier.** Outbound alert connectors and Elastic's AI Assistant are paid features and aren't used.

## Roadmap

- [x] Fix the timestamp offset for live data
- [ ] Correct the timestamp offset in historical data
- [ ] Daily Threat Brief dashboard (last 24 hours)
- [ ] Rebuild the sensor on the latest DShield release, with Filebeat in the build
- [ ] Phase 2: Windows + Sysmon via Winlogbeat, enabling Elastic's prebuilt Windows rules
- [ ] Self-hosted alert forwarding (Python + local LLM triage summaries)

---

## Repository Layout

```
cowrie-elastic-siem/
├── README.md
├── config/filebeat.example.yml       # sanitized Filebeat config
├── docs/
│   ├── dshield-sensor-setup.md       # sensor build and hardening report
│   └── elastic-build.md              # VM, Elasticsearch, Kibana, Filebeat, firewall
├── queries/cowrie-hunting-queries.md # ES|QL and KQL hunting library
├── detections/                       # exported Kibana rules (.ndjson)
└── screenshots/
```
