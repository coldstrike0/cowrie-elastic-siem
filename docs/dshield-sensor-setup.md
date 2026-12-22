# DShield Sensor Setup

*Adapted from my report "Attack Observation 1: Honeypot Configuration Summary" (Revision 7, July 5, 2026). Addresses, ports and credentials are replaced with placeholders.*

## Objective

This document covers the configuration and setup of my honeypot sensor: the hosting environment, installed software, router and firewall changes, issues encountered during setup, and how I resolved them. The SIEM built on top of this sensor is described in the [main README](../README.md).

## Hosting Environment

| | |
|---|---|
| **Hardware** | Raspberry Pi 5, 8 GB RAM, 64 GB SD card |
| **Operating system** | Raspberry Pi OS Lite (64-bit) |
| **Network placement** | Home LAN, exposed through the ISP router's DMZ feature |

I flashed the SD card with Raspberry Pi Imager (OS → Raspberry Pi OS (Other) → Raspberry Pi OS Lite (64-bit)), enabling SSH and setting the username and password during imaging. After connecting the sensor to the router by Ethernet, I connected over SSH (PuTTY from my desktop), updated the system, set the time zone and installed DShield:

```bash
# Update the system
sudo su
apt update -y && apt upgrade -y && apt dist-upgrade -y

# Configure the time zone
raspi-config

# Install DShield
cd /opt
git clone https://github.com/DShield-ISC/dshield.git
cd dshield/bin
./install.sh

# Reboot to finish
reboot
```

## Honeypot Configuration

**Software:** [DShield-ISC/dshield](https://github.com/DShield-ISC/dshield) and its dependencies (Cowrie for SSH/Telnet, web honeypot, firewall log submission to SANS ISC)
**Key changes:** firewall configuration, local logging, `.bashrc` shortcut, backup cron job

### Firewall and network exposure

During the installer's firewall prompts, I restricted administrative SSH to a single host: inbound connections to `<ADMIN_PORT>` are allowed only from my desktop (`<ADMIN_PC_IP>/32`).

My ISP router has a DMZ mode that forwards all ports from the public IPv4 address to one internal device through NAT. I enabled it for the sensor (`<SENSOR_IP>`) and ran DShield's `status.sh`, which reported no errors.

### Local logging

In `/srv/dshield/etc/dshield.ini`, I changed `enable_local_logs=false` to `enable_local_logs=true` so that `/srv/log/` is populated with logs locally as well as submitted to ISC.

### `.bashrc` shortcut

To land in the Cowrie log directory on login:

```bash
echo "cd /srv/cowrie/var/log/cowrie/" >> ~/.bashrc
```

### Backup cron job

As the `cowrie` user, I created a backup script:

```bash
sudo su cowrie
nano /srv/cowrie/bin/logbackup.sh
chmod +x /srv/cowrie/bin/logbackup.sh
```

```bash
#!/bin/bash

COWRIE_LOGDIR="/srv/cowrie/var/log/cowrie"
BACKUPDIR="/srv/cowrie/backups"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

mkdir -p "$BACKUPDIR"

if cp -r "$COWRIE_LOGDIR" "$BACKUPDIR/cowrie_logs_$TIMESTAMP"; then
    echo "[$TIMESTAMP] Backup completed successfully."
else
    echo "[$TIMESTAMP] Backup FAILED." >&2
    exit 1
fi
```

The first run failed because the script couldn't read the log directory, so I added read permissions:

```bash
sudo chmod 755 /srv/cowrie/var/log/cowrie
```

The cron job runs the script at 2:00 AM every three days and logs its output:

```
0 2 */3 * * /srv/cowrie/bin/logbackup.sh >> /srv/cowrie/backups/backup.log 2>&1
```

These backups later supplied four months of history for the SIEM backfill.

## Issues Encountered and Resolutions

### 1. No backup, loss of logging

**Root cause:** I didn't set up backups immediately. The most interesting activity happened within the first two hours of the sensor going live, including what I believe was Redtail malware based on the binaries uploaded. I lost those artifacts when I updated and reinstalled the sensor without saving the downloads directory.

**Resolution:** I had saved the log data for that attack into a text document, preserving the basic details. I then added the backup cron job above, and a hash-verified pre-reset procedure (below), so it can't happen again.

### 2. Permission issues with the backup script

**Root cause:** the backup script couldn't read `/srv/cowrie/var/log/cowrie`.

**Resolution:** adjusted the directory permissions with `chmod` so the script can traverse and read it.

### 3. Missing `fs.pickle` (no TTY logging)

**Root cause:** the sensor wasn't logging TTY sessions. `sudo journalctl -u cowrie -f` showed a file-not-found error for `fs.pickle`.

**Resolution:** regenerated the fake filesystem:

```bash
sudo su cowrie
cd /srv/cowrie
mkdir -p /srv/cowrie/src/cowrie/data
bin/createfs -l honeyfs -o src/cowrie/data/fs.pickle
exit
sudo reboot
```

### 4. Unassigned config values (DShield output not loading)

**Root cause:** after fixing `fs.pickle`, the journal showed:

```
CowrieConfig.getint("output_dshield", "batch_size") [-] Failed to load output engine: dshield
```

The `[output_dshield]` section of `cowrie.cfg` had blank values:

```ini
[output_dshield]
userid = <USER_ID>
auth_key = <AUTH_KEY>
batch_size =
enabled = true
debug =
```

**Resolution:** set `batch_size = 100` and `debug = false`. SSH/Telnet submissions then appeared in my ISC portal. Firewall and web logs had been reporting normally the whole time, so the journal was the only place this failure showed up.

### 5. Admin SSH reachable from the whole LAN

**Root cause:** after submitting the report, I tested admin SSH from a second LAN device (my laptop) and it connected, which it shouldn't have. Listing the rules:

```bash
sudo iptables -L INPUT -n -v --line-numbers
```

showed a broad rule above my per-host rule, with packet hits:

```
ACCEPT  tcp  --  eth0  *  192.168.0.0/16  0.0.0.0/0  tcp dpt:<ADMIN_PORT>
```

The per-host rule below it had zero hits. DShield's firewall setup had generated a `192.168.0.0/16` allow rule for the admin port in addition to the host-specific one.

**Resolution:** deleted the broad rule:

```bash
sudo iptables -D INPUT -i eth0 -s 192.168.0.0/16 -p tcp --dport <ADMIN_PORT> -j ACCEPT
```

leaving only `<ADMIN_PC_IP>`. A retry from the laptop got no reply (the policy is DROP), and I updated `/etc/network/iptables` so the change persists across reboots.

**Lesson:** verify the actual iptables rules (and their packet counters) rather than trusting the configuration prompts.

## Pre-Reset Backup and Verification Procedure

To prevent a repeat of the early data loss, I run a manual, hash-verified backup before any sensor reboot or reinstall. The cron job protects against log rotation; this procedure preserves a complete, integrity-verified snapshot before maintenance.

It covers four locations: web logs (`/srv/log/`), Cowrie logs (`/srv/cowrie/var/log/cowrie/`), TTY sessions (`/srv/cowrie/var/lib/cowrie/tty/`) and attacker-uploaded files (`/srv/cowrie/var/lib/cowrie/downloads/`).

After identifying and mounting a USB drive (`lsblk`), I hash every file, archive the directories, hash the archive, and verify the archive contents against the live hashes:

```bash
# Hash live source data (relative paths so verification resolves cleanly)
cd /
sudo find srv/log srv/cowrie/var/log/cowrie \
  srv/cowrie/var/lib/cowrie/tty srv/cowrie/var/lib/cowrie/downloads \
  -type f -exec sha256sum {} \; | sudo tee /mnt/usb/source_hashes.sha256

# Create and hash the archive
sudo tar -czvf /mnt/usb/sensor_backup_$(date +%F).tar.gz \
  /srv/log /srv/cowrie/var/log/cowrie \
  /srv/cowrie/var/lib/cowrie/tty /srv/cowrie/var/lib/cowrie/downloads
sha256sum /mnt/usb/sensor_backup_$(date +%F).tar.gz \
  | tee /mnt/usb/sensor_backup_$(date +%F).sha256

# Verify archive contents against live hashes BEFORE reinstalling
sudo mkdir -p /tmp/verify_check
sudo tar -xzf /mnt/usb/sensor_backup_<filename>.tar.gz -C /tmp/verify_check
cd /tmp/verify_check
sudo sha256sum -c /mnt/usb/source_hashes.sha256
```

The full procedure, including post-rebuild restore and verification, is in [coldstrike0/dshield-sensor-backup](https://github.com/coldstrike0/dshield-sensor-backup).

## Summary

- **Observations come and go fast.** The most interesting activity happened within the first two hours of the sensor going live, and similar activity might not return for weeks.
- **Logging is the foundation of threat research.** Without backups from day one, that first observation was lost.
- **Exposure is immediate.** An internet-facing device is scanned and probed by automated bots within hours.

I deliberately kept this first build to the bare sensor before adding a SIEM. The next step I planned at the time, adding the Elastic Stack, is what the rest of this repository documents.
