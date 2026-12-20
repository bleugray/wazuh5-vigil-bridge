import sqlite3
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import bridge
import kev
from test_bridge import Mock

C="CVE-2026-12345"
NOW=1797745000

class Routing(TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.path=Path(td.name)
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.api=Mock()
        self.feed=(set(),set(),True)
        self.rows=list(self.api.rows(0,1))
        self.rows[0]["title"]=C
        self.rows[1]["raw_data"]["_source"]["event"]["action"]="other"
        self.api.rows=lambda a,b: iter(self.rows)
        for name,value in [("FLAG",self.path),("catalog",lambda now:self.feed)]:
            obj=patch.object(bridge,name,value)
            obj.start()
            self.addCleanup(obj.stop)
    def sync(self):
        bridge.run(self.api,self.db,"sync",NOW,self.path)
    def test_split(self):
        self.sync()
        self.assertEqual(self.api.sent,{self.rows[1]["finding_id"]})
        self.assertIn(C,(self.path/"patch-summary.txt").read_text())
    def test_later_kev(self):
        self.sync()
        self.rows=[]
        self.feed=({C},set(),True)
        self.sync()
        self.sync()
        self.assertEqual(len(self.api.sent),2)
        self.assertEqual(self.db.execute("SELECT count(*) FROM notified").fetchone()[0],1)
    def test_watch(self):
        self.feed=(set(),{C},True)
        self.sync()
        self.assertTrue(any(i.startswith("wz5-patch-") for i in self.api.sent))
    def test_stale(self):
        self.feed=(set(),set(),False)
        self.sync()
        self.assertEqual(self.api.sent,{r["finding_id"] for r in self.rows})
    def test_unmapped(self):
        self.rows[0]["title"]="unknown"
        self.sync()
        self.assertEqual(len(self.api.sent),2)
    def test_seed_readonly(self):
        bridge.seed(self.api,self.db,NOW,self.path)
        self.assertFalse(self.api.sent)
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_master WHERE name='progress'").fetchone())
    def test_catalog_reject(self):
        with self.assertRaises(ValueError):
            kev.validate(b"<html>")
    def test_failed_alert_retry(self):
        self.feed=({C},set(),True)
        self.rows=self.rows[:1]
        self.api.partial=True
        with self.assertRaises(RuntimeError): self.sync()
        self.assertEqual(self.db.execute("SELECT count(*) FROM notified").fetchone()[0],0)
        self.api.partial=False
        self.rows=[]
        self.sync()
        self.assertEqual(self.db.execute("SELECT count(*) FROM notified").fetchone()[0],1)

class CacheValidation(TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.cache=Path(td.name)/"kev"
        self.watch=Path(td.name)/"watch"
        self.watch.touch()
        self.cache.write_text("".join(f"CVE-2026-{n}\n" for n in range(1000,2200)))
        for key,value in (("KEV",self.cache),("WATCH",self.watch)):
            p=patch.object(bridge,key,value)
            p.start()
            self.addCleanup(p.stop)
    def fresh(self,mtime):
        import os
        os.utime(self.cache,(mtime,mtime))
        with patch.object(bridge.time,"time",return_value=100000.75):
            return bridge.catalog(100000)[2]
    def test_same_second(self): self.assertTrue(self.fresh(100000.5))
    def test_future(self): self.assertFalse(self.fresh(100002))
    def test_expired(self): self.assertFalse(self.fresh(100000.75-86400))
    def test_unavailable_watch(self):
        self.watch.unlink()
        self.assertFalse(self.fresh(100000.5))
    def test_invalid_watch(self):
        self.watch.write_text("CVE-!")
        self.assertFalse(self.fresh(100000.5))
