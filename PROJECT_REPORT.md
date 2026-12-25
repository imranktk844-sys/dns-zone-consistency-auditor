# Project report: DNS Zone Consistency Auditor

## Objective
Detect configuration contradictions and incomplete internal references in a DNS inventory before a change review. This is an AI-assisted portfolio lab, not production deployment or a live DNS security scanner.

## Design
Read a bounded UTF-8 JSON snapshot, validate exact keys and normalize records; group by owner and record type. A deterministic alias graph walk detects cycles once. In-zone address references are checked without any network calls. Findings are sorted and include evidence and a manual follow-up. Reserved example names and documentation IPs make the demo reproducible and safe.

## Reproducible demo
```sh
python audit_zone.py fixtures/healthy.json
python audit_zone.py fixtures/incident.json --format json
python -m unittest discover -s tests -v
```

On Python 3.12, all 31 test cases passed. Healthy inventory: 7 records, no findings. Incident inventory: 10 records, 3 errors and 4 warnings. The CLI correctly returned 1 for incident and 2 for invalid input. See DEMO.json for the captured output.

## Limitations and next round
The tool cannot prove NXDOMAIN, validate external names, follow delegations, read BIND syntax, or verify live DNS. Final hardening adds strict JSON constants and bounded invalid input handling, ASCII hostname normalization, and Unicode TXT validation. New tests cover a 1,500-alias chain, separate cycles and fan-in, deterministic warnings, invalid UTF-8, excessive nesting/size and malformed types. Local tests and both fixtures passed as described above. [Main-branch GitHub Actions CI](https://github.com/imranktk844-sys/dns-zone-consistency-auditor/actions/runs/51786989514) verified all 31 tests on Python 3.10 and 3.12, and reproduced the fixture results. Public portfolio release verified after source, commit history and repository access review.
