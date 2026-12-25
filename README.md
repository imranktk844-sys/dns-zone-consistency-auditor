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

Exactly `zone` and `records`; records have full owner name, type (A, AAAA, CNAME, NS, MX, TXT), integer TTL, value, and MX priority where applicable. ASCII names are normalized to lowercase with an optional final dot removed; internationalized hostnames must use punycode. Record types use the documented uppercase names. TXT values may be Unicode strings but unmatched surrogate codepoints are rejected. The auditor accepts at most 2,000 records / 512 KB. It is not a full DNS zone-file parser and does not support DNSSEC, wildcard owners, SOA or delegated-zone semantics yet.

## Checks

- CNAME coexistence and multiple targets, deterministic cycle detection.
- In-zone CNAME target absent from snapshot.
- Internal MX/NS target is an alias or lacks address records.
- Apex NS presence, inconsistent RRset TTL and duplicate values.
- Schema, bounded UTF-8 input, nonstandard JSON constants, deep/oversized JSON, numeric range, IP family, zone membership and duplicate JSON keys.

Treat absence from an incomplete snapshot as a warning rather than proof of DNS resolution failure. External targets are not resolved or validated; compare with a verified authoritative snapshot before remediation.

## Evidence

Local Python 3.12: 31 tests passed, including a 1,500-alias path, two separate cycles with fan-in, deterministic warning order, case normalization and malformed input rejection. `DEMO.json` is actual CLI output; the hardened auditor produced the identical output. [GitHub Actions main-branch CI](https://github.com/imranktk844-sys/dns-zone-consistency-auditor/actions/runs/51786989514) passed all 31 tests on Python 3.10 and 3.12. See [project report](PROJECT_REPORT.md).
