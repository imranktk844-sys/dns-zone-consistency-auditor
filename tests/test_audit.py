import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from audit_zone import audit, read_snapshot, SnapshotError, Record, MAX_BYTES, MAX_RECORDS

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

    def assert_bad_bytes(self, content):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"input.json"
            path.write_bytes(content)
            result=subprocess.run([sys.executable,str(ROOT/"audit_zone.py"),str(path)],capture_output=True,text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Invalid snapshot:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_invalid_utf8(self):
        self.assert_bad_bytes(b"\xff")

    def test_nonstandard_constant(self):
        self.assert_bad_bytes(b'{"zone":"lab.example","records":[NaN]}')

    def test_deep_json(self):
        self.assert_bad_bytes(b"[" * 2000 + b"0" + b"]" * 2000)

    def test_excessively_large_integer(self):
        self.assert_bad_bytes(b'{"zone":"lab.example","records":' + b"9"*10000 + b"}")

    def test_oversize(self):
        self.assert_bad_bytes(b" " * (MAX_BYTES + 1))

    def test_record_limit(self):
        self.assert_bad({"zone":"lab.example","records":[{}]*(MAX_RECORDS+1)})

    def test_invalid_record_types(self):
        for record in (None, [], 10, {"type":[]}, {"type":True}):
            with self.subTest(record=record):
                self.assert_bad({"zone":"lab.example","records":[record]})

    def test_invalid_owner_confusable(self):
        self.assert_bad(self.record_doc(name="K.lab.example"))

    def test_mx_priority(self):
        for priority in (True, -1, 65536, "10"):
            with self.subTest(priority=priority):
                self.assert_bad(self.record_doc(type="MX",value="mail.lab.example",priority=priority))
        self.assert_bad(self.record_doc(type="MX",value="mail.lab.example"))

    def test_scoped_ip_rejected(self):
        self.assert_bad(self.record_doc(type="AAAA",value="fe80::1%eth0"))

    def test_txt_surrogate_rejected(self):
        self.assert_bad(self.record_doc(type="TXT",value="\ud800"))

    def test_case_and_dot_normalization(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"input.json"
            path.write_text(json.dumps({"zone":"LAB.Example.","records":[
                {"type":"NS","name":"LAB.example.","ttl":300,"value":"NS.lab.EXAMPLE."},
                {"type":"A","name":"ns.LAB.example","ttl":300,"value":"192.0.2.1"},
                {"type":"AAAA","name":"ns.lab.example","ttl":300,"value":"2001:0DB8:0:0::1"},
                {"type":"CNAME","name":"WWW.LAB.Example.","ttl":60,"value":"NS.lab.example."}
            ]}),encoding="utf-8")
            zone,records=read_snapshot(path)
            self.assertEqual(zone,"lab.example")
            self.assertEqual(records[-1].value,"ns.lab.example")
            self.assertEqual(records[2].value,"2001:db8::1")
            self.assertEqual(audit(zone,records),[])

    def test_long_chain(self):
        records=[Record("lab.example","NS",300,"ns.example.net")]
        records.extend(Record(f"a{i}.lab.example","CNAME",300,f"a{i+1}.lab.example") for i in range(1500))
        records.append(Record("a1500.lab.example","A",300,"192.0.2.1"))
        self.assertEqual(audit("lab.example",records),[])

    def test_multiple_cycles_and_fan_in(self):
        records=[Record("lab.example","NS",300,"ns.example.net")]
        records += [Record(f"{a}.lab.example","CNAME",300,f"{b}.lab.example") for a,b in
                    [("a","b"),("b","a"),("c","a"),("d","b"),("e","f"),("f","e"),("g","e")]]
        found=[f for f in audit("lab.example",records) if f.code=="CNAME_LOOP"]
        self.assertEqual([f.owner for f in found],["a.lab.example","e.lab.example"])
        self.assertEqual(audit("lab.example",records),audit("lab.example",list(reversed(records))))

    def test_warning_deterministic(self):
        records=[Record("lab.example","NS",300,"ns.example.net"),
                 Record("a.lab.example","A",1,"192.0.2.1"),
                 Record("a.lab.example","A",2,"192.0.2.1"),
                 Record("b.lab.example","CNAME",60,"missing.lab.example")]
        result=audit("lab.example",records)
        self.assertEqual(result,audit("lab.example",list(reversed(records))))
        self.assertEqual({f.code for f in result},{"RRSET_TTL_MISMATCH","DUPLICATE_RECORD","CNAME_TARGET_MISSING"})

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
