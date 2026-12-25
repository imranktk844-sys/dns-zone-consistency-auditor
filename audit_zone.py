"""Offline DNS snapshot consistency checks. No network requests."""
from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass, asdict
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any

SUPPORTED = {"A", "AAAA", "CNAME", "MX", "NS", "TXT"}
LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
MAX_BYTES = 512_000
MAX_RECORDS = 2_000


class SnapshotError(ValueError):
    pass


@dataclass(frozen=True)
class Record:
    name: str
    type: str
    ttl: int
    value: str
    priority: int | None = None


@dataclass(frozen=True, order=True)
class Finding:
    severity: str
    code: str
    owner: str
    evidence: str
    suggested_check: str


def hostname(value: Any) -> str:
    if not isinstance(value, str):
        raise SnapshotError("DNS names must be strings")
    if not value.isascii():
        raise SnapshotError("DNS names must use ASCII labels (IDNs must be punycode)")
    value = value.lower().removesuffix(".")
    if not value or len(value) > 253 or any(not LABEL.fullmatch(p) for p in value.split(".")):
        raise SnapshotError(f"Invalid DNS name: {value!r}")
    return value


def in_zone(name: str, zone: str) -> bool:
    return name == zone or name.endswith("." + zone)


def exact_int(value: Any, low: int, high: int, field: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise SnapshotError(f"{field} must be an integer in {low}..{high}")
    return value


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict:
    out = {}
    for k, v in pairs:
        if k in out:
            raise SnapshotError(f"Duplicate JSON key: {k}")
        out[k] = v
    return out


def reject_constant(value: str) -> None:
    raise SnapshotError(f"Nonstandard JSON constant: {value}")


def read_snapshot(path: Path) -> tuple[str, list[Record]]:
    try:
        with path.open("rb") as f:
            raw = f.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise SnapshotError("Snapshot exceeds size limit")
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys,
                         parse_constant=reject_constant)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise SnapshotError(str(exc)) from exc
    if not isinstance(doc, dict) or set(doc) != {"zone", "records"}:
        raise SnapshotError("Snapshot requires exactly zone and records")
    zone = hostname(doc["zone"])
    if not isinstance(doc["records"], list) or len(doc["records"]) > MAX_RECORDS:
        raise SnapshotError("records must be a list of at most 2000 records")
    records = []
    for idx, obj in enumerate(doc["records"], 1):
        try:
            if not isinstance(obj, dict):
                raise SnapshotError("record must be an object")
            kind = obj.get("type")
            if not isinstance(kind, str) or kind not in SUPPORTED:
                raise SnapshotError(f"Unsupported record type: {kind!r}")
            fields = {"name", "type", "ttl", "value"} | ({"priority"} if kind == "MX" else set())
            if set(obj) != fields:
                raise SnapshotError(f"{kind} requires exactly {sorted(fields)}")
            owner = hostname(obj["name"])
            if not in_zone(owner, zone):
                raise SnapshotError(f"Owner outside declared zone: {owner}")
            ttl = exact_int(obj["ttl"], 0, 2_147_483_647, "TTL")
            value = obj["value"]
            priority = None
            if kind in {"A", "AAAA"}:
                if not isinstance(value, str):
                    raise SnapshotError("IP address must be a string")
                addr = ipaddress.ip_address(value)
                if addr.version != (4 if kind == "A" else 6) or "%" in value:
                    raise SnapshotError(f"IP address family mismatch for {kind}")
                value = str(addr)
            elif kind in {"CNAME", "NS", "MX"}:
                value = hostname(value)
                if kind == "MX":
                    priority = exact_int(obj["priority"], 0, 65535, "MX priority")
            elif not isinstance(value, str):
                raise SnapshotError("TXT value must be a string")
            elif any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
                raise SnapshotError("TXT value contains an unpaired Unicode surrogate")
            records.append(Record(owner, kind, ttl, value, priority))
        except (SnapshotError, ValueError) as exc:
            raise SnapshotError(f"Record {idx}: {exc}") from exc
    return zone, records


def audit(zone: str, records: list[Record]) -> list[Finding]:
    rrsets: dict[tuple[str, str], list[Record]] = defaultdict(list)
    by_owner: dict[str, dict[str, list[Record]]] = defaultdict(dict)
    for rec in records:
        rrsets[(rec.name, rec.type)].append(rec)
    for (owner, kind), rrset in rrsets.items():
        by_owner[owner][kind] = rrset
    findings = set()

    def emit(severity: str, code: str, owner: str, evidence: str, check: str) -> None:
        findings.add(Finding(severity, code, owner, evidence, check))

    if "NS" not in by_owner.get(zone, {}):
        emit("ERROR", "APEX_NS_MISSING", zone, "No apex NS record in snapshot",
             "Confirm snapshot completeness and authoritative NS configuration.")
    for (owner, kind), rrset in sorted(rrsets.items()):
        ttls = sorted({r.ttl for r in rrset})
        unique = {(r.value, r.priority) for r in rrset}
        if len(ttls) > 1:
            emit("WARNING", "RRSET_TTL_MISMATCH", owner, f"{kind}: TTLs {ttls}",
                 "Compare TTL values across the complete RRset.")
        if len(unique) < len(rrset):
            emit("WARNING", "DUPLICATE_RECORD", owner, f"{kind}: {len(rrset)-len(unique)} duplicate(s)",
                 "Review duplicate entries before changing the zone.")
        if kind == "CNAME":
            if len(unique) > 1:
                emit("ERROR", "CNAME_MULTIPLE_TARGETS", owner, f"{len(unique)} distinct targets",
                     "Use one canonical target for the alias.")
            conflicting = sorted(set(by_owner[owner]) - {"CNAME"})
            if conflicting:
                emit("ERROR", "CNAME_COEXISTS", owner, f"CNAME with {', '.join(conflicting)}",
                     "Confirm the owner should be an alias or other records, not both.")
        for rec in rrset:
            if kind in {"MX", "NS"} and in_zone(rec.value, zone):
                target = by_owner.get(rec.value, {})
                if "CNAME" in target:
                    emit("ERROR", "SERVICE_TARGET_ALIAS", owner, f"{kind} targets CNAME {rec.value}",
                         "Verify MX/NS target points directly to a hostname with address records.")
                elif not ({"A", "AAAA"} & set(target)):
                    emit("WARNING", "SERVICE_TARGET_NO_ADDRESS", owner,
                         f"{kind} target {rec.value} lacks A/AAAA in snapshot",
                         "Check the authoritative address records or delegated child zone.")

    # Walk unambiguous CNAME chains; repeated owners are cycles.
    aliases = {}
    for (owner, kind), rrset in rrsets.items():
        if kind == "CNAME" and len({r.value for r in rrset}) == 1:
            aliases[owner] = rrset[0].value
    done = set()
    for start in sorted(aliases):
        if start in done:
            continue
        path, pos = [], {}
        cur = start
        while cur in aliases and cur not in pos and cur not in done:
            pos[cur] = len(path)
            path.append(cur)
            cur = aliases[cur]
        if cur in pos:
            cycle = path[pos[cur]:]
            pivot = cycle.index(min(cycle))
            cycle = cycle[pivot:] + cycle[:pivot]
            emit("ERROR", "CNAME_LOOP", cycle[0], " -> ".join(cycle + [cycle[0]]),
                 "Break the alias cycle by verifying the intended canonical destination.")
        done.update(path)
    for owner, target in sorted(aliases.items()):
        if in_zone(target, zone) and target not in by_owner:
            emit("WARNING", "CNAME_TARGET_MISSING", owner, f"Target {target} absent from snapshot",
                 "Check complete snapshots and delegation before assuming NXDOMAIN.")

    return sorted(findings, key=lambda f: (f.severity != "ERROR", f.code, f.owner, f.evidence))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path, help="A synthetic or authorized offline JSON snapshot")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        zone, records = read_snapshot(args.snapshot)
        findings = audit(zone, records)
    except SnapshotError as exc:
        print(f"Invalid snapshot: {exc}", file=sys.stderr)
        return 2
    errors = sum(f.severity == "ERROR" for f in findings)
    warnings = len(findings) - errors
    report = {"zone": zone, "records": len(records), "errors": errors, "warnings": warnings,
              "findings": [asdict(f) for f in findings]}
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(f"{zone}: {len(records)} records | {errors} error(s) | {warnings} warning(s)")
        for f in findings:
            print(f"[{f.severity}] {f.code} {f.owner}: {f.evidence}\n  Check: {f.suggested_check}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
