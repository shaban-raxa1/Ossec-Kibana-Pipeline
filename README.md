# ossec-kibana-pipeline

Get OSSEC HIDS alerts into Elasticsearch and onto a Kibana dashboard, without Logstash.

OSSEC writes alerts as multi-line text blocks, which Filebeat can't split reliably. I needed a dashboard for an OSSEC rollout, so I wrote a small converter that turns `alerts.log` into one JSON document per alert. Filebeat ships that, and an ingest pipeline adds severity buckets and GeoIP.

```
OSSEC alerts.log ──> ossec_alerts_to_json.py ──> alerts.ndjson ──> Filebeat ──> ES ingest pipeline ──> Kibana
   (multi-line)          (systemd, --follow)                                     (severity, GeoIP)
```

## Layout

```
scripts/ossec_alerts_to_json.py   converter (one-shot or --follow, handles log rotation)
systemd/ossec-json.service        runs the converter continuously
elasticsearch/index-template.json mappings (ip, geo_point, keyword where it matters)
elasticsearch/ingest-pipeline.json @timestamp, severity, GeoIP
filebeat/filebeat.yml             filestream input with ndjson parser
samples/alerts.log                sample alerts for testing
docs/dashboard.md                 the panels and how to build them
```

## Quick test

```bash
python3 scripts/ossec_alerts_to_json.py samples/alerts.log
```

Each alert becomes one line:

```json
{"alert_id": "1764803649.1021", "groups": ["syslog", "sshd", "authentication_failed"], "source": "ossec",
 "timestamp": "2026-12-03T21:14:09", "agent": "web01", "agent_ip": "10.0.0.5", "location": "/var/log/auth.log",
 "rule_id": 5716, "level": 5, "description": "SSHD authentication failed.", "src_ip": "203.0.113.9", "user": "root", ...}
```

## Setup

**1. Elasticsearch**: load the pipeline and template. Set the pipeline's `timezone` to your OSSEC manager's local zone first. OSSEC logs local time without an offset.

```bash
curl -u elastic -X PUT "https://es:9200/_ingest/pipeline/ossec-alerts" \
     -H 'Content-Type: application/json' -d @elasticsearch/ingest-pipeline.json
curl -u elastic -X PUT "https://es:9200/_index_template/ossec-alerts" \
     -H 'Content-Type: application/json' -d @elasticsearch/index-template.json
```

**2. Converter** on the OSSEC manager:

```bash
sudo mkdir -p /opt/ossec-kibana-pipeline && sudo cp -r scripts /opt/ossec-kibana-pipeline/
sudo cp systemd/ossec-json.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now ossec-json
```

**3. Filebeat**: copy `filebeat/filebeat.yml`, set the hosts and credentials (use the keystore, not plain text), and start it.

**4. Kibana**: create the `ossec-alerts-*` data view and build the panels in `docs/dashboard.md`.

## Notes

- The converter only adds fields OSSEC actually printed. It doesn't guess. Anything not recognised ends up in `full_log`.
- Mapping is `dynamic: false`, so a malformed alert can't explode the field count.
- If you're on Wazuh rather than OSSEC, you don't need this. Wazuh already writes `alerts.json`.

## License

MIT
