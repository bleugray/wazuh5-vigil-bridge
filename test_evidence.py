import contextlib
import io
import json
import unittest
from unittest.mock import patch
import bridge
from test_bridge import Mock

# Synthetic fixtures with mock process IDs.
def hit(pid=1010, message=bridge.POLICY, total=1):
    row = Mock().search(0,1)["hits"]["hits"][0]
    src = row["_source"]
    src["wazuh"]["rule"]["mitre"] = {"technique":{"id":["T1552"]},
                                     "subtechnique":{"id":["T1552.001"]}}
    src.update(message=message,process={"pid":pid, "command_line":"SECRET"},
               event={"provider":bridge.PS,"code":"4104","original":f"""
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
<System><EventID>4104</EventID><Security UserID='S-1-5-18'/></System>
<EventData><Data Name='MessageNumber'>1</Data><Data Name='MessageTotal'>{total}</Data>
<Data Name='ScriptBlockText'>{message}</Data><Data Name='Path'>SECRET</Data></EventData></Event>"""})
    return row

def ev(row):
    return bridge.convert(row)["raw_data"]["_source"]["powershell_evidence"]

class Evidence(unittest.TestCase):
    def test_policy(self):
        for pid in (1010,1020,1030):
            item = hit(pid)
            data = ev(item)
            self.assertEqual(data["account"],"LocalSystem")
            self.assertEqual(data["pid"],pid)
            self.assertEqual(data["summary"],bridge.CHECK)
            finding=bridge.convert(item)
            self.assertIn("T1552.001",finding["mitre_predictions"])
            self.assertIn("PasswordHistorySize",finding["description"])
            self.assertNotIn("SECRET",json.dumps(finding))
            self.assertNotIn("secedit",json.dumps(finding))
            self.assertEqual(finding["finding_id"],next(Mock().rows(0,1))["finding_id"])
    def test_untrusted_text(self):
        for msg in ("$env:token='SECRET'",bridge.POLICY+"; echo SECRET", "SECRET"*30000):
            row=hit(message=msg)
            self.assertNotIn("summary",ev(row))
            self.assertNotIn("SECRET",json.dumps(bridge.convert(row)))
    def test_missing_or_malformed(self):
        for xml in (None, "<", "<!DOCTYPE Event>", 123):
            row=hit()
            row["_source"]["event"]["original"]=xml
            self.assertNotIn("summary",ev(row))
    def test_partial(self):
        self.assertNotIn("summary",ev(hit(total=2)))
        item=hit(message="SECRET")
        item["_source"]["message"]=bridge.POLICY
        self.assertNotIn("summary",ev(item))
    def test_other_provider(self):
        row=hit(message="SECRET")
        row["_source"]["event"]["provider"]="other"
        self.assertNotIn("SECRET",json.dumps(bridge.convert(row)))
        self.assertNotIn("powershell_evidence",bridge.convert(row)["raw_data"]["_source"])
    def test_review(self):
        stream=io.StringIO()
        api=Mock()
        with patch.object(api,"rows",return_value=[bridge.convert(hit(p)) for p in (1010,1020,1030)]), patch.object(api,"vigil") as call, contextlib.redirect_stdout(stream):
            bridge.review(api,1797786000)
            call.assert_not_called()
        self.assertIn("'system_matches': 3",stream.getvalue())
        self.assertNotIn("SECRET",stream.getvalue())
    def test_wire(self):
        api=Mock()
        with patch.object(api,"vigil",return_value=dict(success=True,findings_total=1,findings_imported=1,findings_skipped=0,findings_errors=0)) as call:
            api.post([bridge.convert(hit(message="SECRET"))])
            self.assertNotIn("SECRET",call.call_args.args[1])
            self.assertNotIn("original",call.call_args.args[1])
