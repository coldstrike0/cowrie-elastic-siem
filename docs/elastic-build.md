# Elastic Stack build notes

How the SIEM side of the project was built. The sensor build is in [dshield-sensor-setup.md](dshield-sensor-setup.md).

## 1. VM

- Ubuntu Server 24.04 LTS (chosen over 26.04 because Elasticsearch's support matrix didn't list 26.04 yet)
- 4 vCPU, 8 GB RAM, 100 GB disk
- **Bridged networking** so the sensor can reach it; DHCP reservation for a fixed IP
- OpenSSH server for administration (the server console has no clipboard)

## 2. Elasticsearch

```bash
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/9.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-9.x.list
sudo apt update && sudo apt install -y elasticsearch
sudo systemctl daemon-reload && sudo systemctl enable --now elasticsearch
```

Security auto-configuration enables TLS and authentication and prints the `elastic` superuser password. Verify with:

```bash
sudo curl --cacert /etc/elasticsearch/certs/http_ca.crt -u elastic https://localhost:9200
```

## 3. Kibana

```bash
sudo apt install -y kibana
sudo sed -i 's/^#server.host: "localhost"/server.host: "0.0.0.0"/' /etc/kibana/kibana.yml
sudo systemctl enable --now kibana
sudo /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s kibana
sudo /usr/share/kibana/bin/kibana-verification-code
```

Enrollment pins the Elasticsearch CA by fingerprint, uses a 30-minute enrollment-only API key, and leaves Kibana running under the `elastic/kibana` service account. The verification code proves the browser user has shell access to the host.

Detection rules need encryption keys:

```bash
sudo /usr/share/kibana/bin/kibana-encryption-keys generate -q   # append output to kibana.yml
sudo systemctl restart kibana
```

## 4. Filebeat API key (least privilege)

On first run the key needs enough privileges to create its index templates, ILM policy, and ingest pipeline:

```bash
sudo curl --cacert /etc/elasticsearch/certs/http_ca.crt -u elastic -X POST "https://localhost:9200/_security/api_key" -H 'Content-Type: application/json' -d '{
  "name": "filebeat-funhouse",
  "role_descriptors": {
    "filebeat_writer": {
      "cluster": ["monitor", "read_ilm", "read_pipeline", "manage_index_templates", "manage_ilm", "manage_ingest_pipelines"],
      "indices": [{ "names": ["filebeat-*"], "privileges": ["create_doc", "auto_configure", "view_index_metadata"] }]
    }
  }
}'
```

The key can write to `filebeat-*` (`create_doc`, `auto_configure`, `view_index_metadata`); it can't read or delete SIEM data. The `manage_*` cluster privileges are only needed on first run. Note: explicit data stream creation needs `create_index`; without it, Filebeat's first setup attempt returns a 403 and the stream is created automatically on first write through `auto_configure`.

CA fingerprint for Filebeat:

```bash
sudo openssl x509 -fingerprint -sha256 -noout -in /etc/elasticsearch/certs/http_ca.crt | cut -d= -f2 | tr -d ':'
```

### Tightening the key after setup

Once the templates, ILM policy, and pipeline exist, the `manage_*` privileges are no longer used, so the key is updated **in place** to drop them (same key value, so the Filebeat keystore is untouched). Confirm the current role first, then update, then restart Filebeat on the sensor and watch the log for any 403:

```bash
# On the VM — look up the key id and current role
sudo curl --cacert /etc/elasticsearch/certs/http_ca.crt -u elastic \
  "https://localhost:9200/_security/api_key?name=filebeat-funhouse&pretty"

# Update in place to the minimal ongoing-shipping role
sudo curl --cacert /etc/elasticsearch/certs/http_ca.crt -u elastic \
  -X PUT "https://localhost:9200/_security/api_key/<KEY_ID>?pretty" \
  -H 'Content-Type: application/json' -d '{
  "role_descriptors": {
    "filebeat_writer": {
      "cluster": ["monitor", "read_ilm", "read_pipeline"],
      "indices": [
        { "names": ["filebeat-*"], "privileges": ["create_doc", "auto_configure", "view_index_metadata"] }
      ]
    }
  }
}'
```

```bash
# On the sensor — verify Filebeat still ships cleanly
sudo filebeat test output
sudo systemctl restart filebeat
sudo journalctl -u filebeat -f   # expect no 403 / unauthorized
```

A stolen key now carries no cluster-management power: it can only append documents to `filebeat-*`. See [Authentication & key security](../README.md#authentication--key-security) in the main README for the threat model.

## 5. Filebeat on the sensor

Installed from the same Elastic repo (ARM64). Config: [../config/filebeat.example.yml](../config/filebeat.example.yml). The `timezone` setting on the timestamp processor is required on this sensor: Cowrie writes local time with a UTC `Z` label.

```bash
sudo filebeat keystore create && sudo filebeat keystore add ES_API_KEY
sudo filebeat test config && sudo filebeat test output
sudo systemctl enable --now filebeat
```

## 6. Backfill

Each three-day backup held about eight days of rotated logs, so days overlapped across backups. One copy of each daily file was staged with hard links (no extra space):

```bash
sudo bash -c '
STAGE=/srv/cowrie/backfill; mkdir -p "$STAGE"
for f in /srv/cowrie/backups/cowrie_logs_*/cowrie.json.20*; do
  name=$(basename "$f"); [ -e "$STAGE/$name" ] || ln "$f" "$STAGE/$name"
done'
```

Result: 124 unique days, 2.3 GB, ingested through a second Filebeat input tagged `backfill: true`.

## 7. Host firewall

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from <ADMIN_PC> to any port 22 proto tcp
sudo ufw allow from <ADMIN_PC> to any port 5601 proto tcp
sudo ufw allow from <SENSOR> to any port 9200 proto tcp
sudo ufw enable
```

Verified: the sensor can reach 9200 (401 without credentials) but times out on 5601; the admin PC keeps SSH and Kibana.
