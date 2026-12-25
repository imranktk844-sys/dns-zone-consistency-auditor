import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from audit_zone import audit, read_snapshot, SnapshotError, Record

ROOT = Path(__file__).resolve().parents[1]


class ZoneTests(unittest.TestCase):
    def codes(self, records):
        return {f.code for f in audit("lab.example", records)}

    def test_healthy(self):
        self.assertEqual(audit(*read_snapshot(ROOT / "fixtures/healthy.json")), [])

    def test_incident(self):
        codes = {f.code for f in audit(*read_snapshot(ROOT / "fixtures/incident.json"))}
        self.assertEqual(codes, {"SERVICE_TARGET_ALIAS", "RRSET_TTL_MISMATCH", "DUPLICATE_RECORD",
                                 "SERVICE_TARGET_NO_ADDRESS", "CNAME_TARGET_MISSING", "CNAME_LOOP",
                                 "CNAME_COEXISTS"})

    def test_single_loop(self):
        records = [Record("a.lab.example","CNAME",300,"a.lab.example")]
        self.assertIn("CNAME_LOOP", self.codes(records))

    def test_loop_once(self):
        records = [Record("a.lab.example","CNAME",300,"b.lab.example"),
                   Record("b.lab.example","CNAME",300,"a.lab.example"),
                   Record("c.lab.example","CNAME",300,"b.lab.example")]
        self.assertEqual(sum(f.code == "CNAME_LOOP" for f in audit("lab.example", records)), 1)

    def test_ambiguous_cname(self):
        records=[Record("a.lab.example","CNAME",300,"x.example.net"),
                 Record("a.lab.example","CNAME",300,"y.example.net")]
        self.assertIn("CNAME_MULTIPLE_TARGETS",self.codes(records))

    def test_external_target_is_not_checked(self):
        records=[Record("lab.example","NS",300,"ns.example.net"),
                 Record("www.lab.example","CNAME",300,"external.example.net")]
        self.assertEqual(self.codes(records),set())

    def assert_bad(self, doc):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"input.json"
            path.write_text(json.dumps(doc) if not isinstance(doc,str) else doc, encoding="utf-8")
            with self.assertRaises(SnapshotError):
                read_snapshot(path)

    def record_doc(self, **kwargs):
        rec={"name":"a.lab.example","type":"A","ttl":60,"value":"192.0.2.1"}
        rec.update(kwargs)
        return {"zone":"lab.example","records":[rec]}

    def test_bad_family(self): self.assert_bad(self.record_doc(value="2001:db8::1"))
    def test_outside_zone(self): self.assert_bad(self.record_doc(name="notlab.example"))
    def test_boolean_ttl(self): self.assert_bad(self.record_doc(ttl=True))
    def test_negative_ttl(self): self.assert_bad(self.record_doc(ttl=-1))
    def test_duplicate_json_key(self): self.assert_bad('{"zone":"lab.example","zone":"test.example","records":[]}')
    def test_unsupported_record(self): self.assert_bad(self.record_doc(type="SOA"))
    def test_unknown_field(self): self.assert_bad(self.record_doc(extra="bad"))

    def run_cli(self, filename):
        return subprocess.run([sys.executable, str(ROOT/"audit_zone.py"),str(ROOT/"fixtures"/filename),
                               "--format","json"], capture_output=True, text=True)

    def test_healthy_exit(self):
        result=self.run_cli("healthy.json")
        self.assertEqual(result.returncode,0)
        self.assertEqual(json.loads(result.stdout)["errors"],0)

    def test_incident_exit(self):
        result=self.run_cli("incident.json")
        self.assertEqual(result.returncode,1)
        self.assertEqual(json.loads(result.stdout)["errors"],3)

    def test_missing_file_exit(self):
        result=self.run_cli("not-existing.json")
        self.assertEqual(result.returncode,2)
        self.assertIn("Invalid snapshot",result.stderr)


if __name__ == "__main__":
    unittest.main()
