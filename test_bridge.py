import sqlite3
import unittest
import bridge

class Mock(bridge.Bridge):
    def __init__(self):
        self.ids = ["1","2"]
        self.sent = set()
        self.partial = self.failed = False
    def search(self,start,end):
        hits = [{"_index":".ds-wazuh-findings-v5-security-000001","_id":i,
                 "_source":{"@timestamp":"2026-12-19T12:00:00.598166243Z",
                 "wazuh":{"agent":{"name":"testhost"},"rule":{"level":"high",
                 "title":"test","id":"00000000-0000-4000-8000-000000000001",
                 "mitre":{"technique":{"id":["T1068","T1190"]}}}},
                 "event":{"action":"vulnerability-detected"}}} for i in self.ids]
        return {"_shards":{"failed":int(self.failed),"successful":8,"total":8},
                "timed_out":False,"hits":{"total":{"relation":"eq","value":len(hits)},"hits":hits}}
    def vigil(self,path,body=None):
        if path=="jobs": return []
        from urllib.parse import parse_qs
        import json
        form=parse_qs(body)
        assert form["format"]==["jsonl"] and form["data_type"]==["finding"]
        rows = [json.loads(line) for line in form["data"][0].splitlines()]
        n=len(self.sent)
        for row in rows:
            self.sent.add(row["finding_id"])
            if self.partial: break
        added=len(self.sent)-n
        return dict(success=True,findings_total=len(rows),findings_imported=added,
                    findings_errors=int(self.partial),findings_skipped=len(rows)-added)

class Tests(unittest.TestCase):
    def setUp(self):
        self.api=Mock()
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
    def call(self,mode): bridge.run(self.api,self.db,mode,1797745000)
    def test_modes(self):
        self.call("preview")
        self.assertEqual(len(self.api.sent),0)
        self.call("pilot")
        self.assertEqual(len(self.api.sent),1)
        self.assertIsNone(self.db.execute("SELECT * FROM progress").fetchone())
        self.call("sync")
        self.call("sync")
        self.assertEqual(len(self.api.sent),2)
        self.assertEqual(self.db.execute("SELECT until_s FROM progress").fetchone()[0],1797745000)
    def test_retry(self):
        self.api.partial=True
        with self.assertRaises(RuntimeError): self.call("sync")
        self.assertIsNone(self.db.execute("SELECT * FROM progress").fetchone())
        self.api.partial=False
        self.call("sync")
        self.assertEqual(len(self.api.sent),2)
    def test_shards(self):
        self.api.failed=True
        with self.assertRaises(RuntimeError): self.call("sync")
        self.assertIsNone(self.db.execute("SELECT * FROM progress").fetchone())
    def test_mapping(self):
        row=next(self.api.rows(1,2))
        self.assertEqual(row["entity_context"]["hostnames"],["testhost"])
        self.assertEqual(row["mitre_predictions"],{"T1068":None,"T1190":None})
        self.assertTrue(row["timestamp"].endswith("598166243Z"))
    def test_overflow(self):
        self.api.ids=list(range(1,502))
        with self.assertRaises(RuntimeError): list(self.api.rows(1,3))
if __name__=="__main__": unittest.main()
