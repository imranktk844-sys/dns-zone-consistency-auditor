# DNS Zone Consistency Auditor

An **offline, AI-assisted networking lab** for reviewing a JSON representation of DNS records before an operational change. It does not query nameservers, modify DNS, or claim actual resolver reachability. The fixtures use reserved documentation addresses and example names.

## Run

Python 3.10+; no third-party dependencies.

```sh
python -m unittest discover -s tests -v
python audit_zone.py fixtures/healthy.json
python audit_zone.py fixtures/incident.json --format json
```

The healthy fixture exits 0. The incident fixture exits 1 and reports 3 errors and 4 warnings. Invalid snapshots exit 2 with a concise diagnostic. Both warnings and errors fail the offline audit; triage warnings manually before making changes.

## Supported input

Exactly `zone` and `records`; records have full owner name, type (A, AAAA, CNAME, NS, MX, TXT), integer TTL, value, and MX priority where applicable. Names are normalized to lowercase, optional final dot removed. The auditor accepts at most 2,000 records / 512 KB. It is not a full DNS zone-file parser and does not support DNSSEC, wildcard owners, SOA or delegated-zone semantics yet.

## Checks

- CNAME coexistence and multiple targets, deterministic cycle detection.
- In-zone CNAME target absent from snapshot.
- Internal MX/NS target is an alias or lacks address records.
- Apex NS presence, inconsistent RRset TTL and duplicate values.
- Schema, numeric range, IP family, zone membership and duplicate JSON keys.

Treat absence from an incomplete snapshot as a warning rather than proof of DNS resolution failure. External targets are not resolved or validated; compare with a verified authoritative snapshot before remediation.

## Evidence

Local Python 3.12: 16 tests passed. `DEMO.json` is actual CLI output. GitHub Actions workflow is provided for later verification; results are not yet claimed. See [project report](PROJECT_REPORT.md).
