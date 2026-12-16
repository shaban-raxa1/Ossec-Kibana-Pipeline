#!/usr/bin/env python3
"""
ossec_alerts_to_json.py - convert OSSEC alerts.log (multi-line) to NDJSON.

OSSEC writes alerts as multi-line blocks:

    ** Alert 1764803649.12345: mail  - syslog,sshd,authentication_failed,
    2026 Dec 03 21:14:09 (web01) 10.0.0.5->/var/log/auth.log
    Rule: 5716 (level 5) -> 'SSHD authentication failed.'
    Src IP: 203.0.113.9
    User: root
    Dec  3 21:14:09 web01 sshd[2211]: Failed password for root from 203.0.113.9 port 51122 ssh2

Elasticsearch / Filebeat want one JSON document per line. This script does
that conversion, either once over a file or continuously with --follow.

Usage:
    ossec_alerts_to_json.py /var/ossec/logs/alerts/alerts.log -o alerts.ndjson
    ossec_alerts_to_json.py /var/ossec/logs/alerts/alerts.log --follow -o /var/log/ossec-json/alerts.ndjson
"""

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timezone

RE_HEADER = re.compile(r"^\*\* Alert (?P<id>\d+\.\d+):(?P<flags>[^-]*)-\s*(?P<groups>.*)$")
RE_WHEN = re.compile(
    r"^(?P<ts>\d{4} \w{3} \d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?:\((?P<agent>[^)]+)\)\s+(?P<agent_ip>\S+?)->(?P<location>.+)"
    r"|(?P<host>\S+?)->(?P<local_loc>.+))$"
)
RE_RULE = re.compile(r"^Rule: (?P<rule>\d+) \(level (?P<level>\d+)\) -> '(?P<desc>.*)'$")
FIELD_LINES = {
    "Src IP": "src_ip",
    "Src Port": "src_port",
    "Dst IP": "dst_ip",
    "Dst Port": "dst_port",
    "User": "user",
}


def parse_block(lines):
    if not lines:
        return None
    m = RE_HEADER.match(lines[0])
    if not m:
        return None

    doc = {
        "alert_id": m.group("id"),
        "groups": [g for g in m.group("groups").strip().strip(",").split(",") if g],
        "source": "ossec",
    }
    body = []
    for line in lines[1:]:
        if "timestamp" not in doc:
            w = RE_WHEN.match(line)
            if w:
                ts = datetime.strptime(w.group("ts"), "%Y %b %d %H:%M:%S")
                # OSSEC logs in manager local time; we record it as given and let the
                # ingest pipeline apply the manager's timezone.
                doc["timestamp"] = ts.strftime("%Y-%m-%dT%H:%M:%S")
                if w.group("agent"):
                    doc["agent"] = w.group("agent")
                    doc["agent_ip"] = w.group("agent_ip")
                    doc["location"] = w.group("location")
                else:
                    doc["agent"] = w.group("host")
                    doc["location"] = w.group("local_loc")
                continue
        r = RE_RULE.match(line)
        if r and "rule_id" not in doc:
            doc["rule_id"] = int(r.group("rule"))
            doc["level"] = int(r.group("level"))
            doc["description"] = r.group("desc")
            continue
        if ": " in line:
            key, _, val = line.partition(": ")
            if key in FIELD_LINES and FIELD_LINES[key] not in doc:
                v = val.strip()
                if v and v != "(none)":
                    doc[FIELD_LINES[key]] = int(v) if key.endswith("Port") and v.isdigit() else v
                continue
        body.append(line)

    if body:
        doc["full_log"] = "\n".join(body).strip()
    if "rule_id" not in doc:
        return None
    return doc


def iter_blocks(fh):
    block = []
    for raw in fh:
        line = raw.rstrip("\n")
        if line.startswith("** Alert "):
            if block:
                yield block
            block = [line]
        elif block:
            if line.strip() == "" and len(block) > 2:
                yield block
                block = []
            elif line.strip():
                block.append(line)
    if block:
        yield block


def follow(path, poll=1.0):
    """Yield lines appended to path, reopening on rotation."""
    fh = open(path, "r", encoding="utf-8", errors="replace")
    fh.seek(0, os.SEEK_END)
    inode = os.fstat(fh.fileno()).st_ino
    while True:
        line = fh.readline()
        if line:
            yield line
            continue
        time.sleep(poll)
        try:
            if os.stat(path).st_ino != inode:
                fh.close()
                fh = open(path, "r", encoding="utf-8", errors="replace")
                inode = os.fstat(fh.fileno()).st_ino
        except FileNotFoundError:
            continue


def main():
    ap = argparse.ArgumentParser(description="OSSEC alerts.log -> NDJSON")
    ap.add_argument("input", help="alerts.log path, or '-' for stdin")
    ap.add_argument("-o", "--output", help="output file (default stdout)")
    ap.add_argument("--follow", action="store_true", help="keep reading new alerts")
    args = ap.parse_args()

    out = open(args.output, "a", encoding="utf-8") if args.output else sys.stdout
    if args.follow:
        if args.input == "-":
            sys.exit("--follow needs a file path")
        source = follow(args.input)
    else:
        source = sys.stdin if args.input == "-" else open(args.input, "r", encoding="utf-8", errors="replace")

    count = skipped = 0
    for block in iter_blocks(source):
        doc = parse_block(block)
        if doc is None:
            skipped += 1
            continue
        doc["ingested_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        out.write(json.dumps(doc, ensure_ascii=False) + "\n")
        count += 1
        if args.follow:
            out.flush()

    if not args.follow:
        print(f"converted {count} alerts, skipped {skipped} blocks", file=sys.stderr)


if __name__ == "__main__":
    main()
