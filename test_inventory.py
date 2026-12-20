import tempfile
import unittest
from unittest.mock import patch
from inventory33 import *

def agent(a):
    return dict(wazuh={'agent':{'id':a,'name':'host-'+a}})

def finding(a,p='pkg',v='1',s='Medium',c='CVE-2026-25792'):
    return dict(**agent(a),package=dict(name=p,version=v),vulnerability=dict(id=c,severity=s))

class Test(unittest.TestCase):
    def report(self,rows):
        return render([agent('004'),agent('005')],rows,{'CVE-2026-25792'},1)

    def test_duplicates(self):
        out=self.report([finding('004'),finding('004'),finding('004',v='2',s='High')])
        self.assertIn('1 agent-CVE pairs | 2 package groups | 1 KEV pairs',out)
        self.assertIn('High=1 Medium=0',out)
        self.assertIn('pkg [1], pkg [2]',out)

    def test_group(self):
        out=self.report([finding('004'),finding('004',c='CVE-2026-12345')])
        self.assertIn('2 agent-CVE pairs | 1 package groups',out)

    def test_coverage(self):
        out=self.report([finding('007')])
        self.assertIn('3 agent IDs',out)
        self.assertIn('system record missing',out)
        self.assertEqual(out.count('NO VULNERABILITY ROWS'),2)
        self.assertIn('KEV | 007',out)

    def test_partial(self):
        d=dict(_shards=dict(successful=1,failed=0,total=1),timed_out=False,
               hits=dict(total=dict(relation='eq',value=1),hits=[]))
        with self.assertRaises(ValueError): hits(d)
        d['hits']['hits']=[{'_source':agent('004')}]
        self.assertEqual(hits(d),[agent('004')])
        with self.assertRaises(ValueError): hits(dict(d,terminated_early=True))

    def test_feed(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'kev'
            p.write_text('\n'.join(f'CVE-2026-{i}' for i in range(1000,2002)))
            self.assertEqual(len(feed(p,time.time())),1002)
            with self.assertRaises(ValueError): feed(p,time.time()+DAY+1)

    def test_failure_invalidates_report(self):
        with tempfile.TemporaryDirectory() as td,patch.dict(os.environ,STATE_DIRECTORY=td,CREDENTIALS_DIRECTORY=td),patch('inventory33.Index',side_effect=ValueError):
            out=Path(td)/'inventory.txt'
            out.write_text('old')
            with self.assertRaises(ValueError): main()
            self.assertTrue(out.read_text().startswith('INCOMPLETE'))

    def test_search(self):
        idx=Index.__new__(Index)
        idx.ctx=None
        idx.auth='test'
        with patch('inventory33.http.client.HTTPSConnection') as conn:
            r=conn.return_value.getresponse.return_value
            r.status=200
            r.read.return_value=json.dumps(dict(_shards=dict(successful=1,failed=0,total=1),
                timed_out=False,hits=dict(total=dict(relation='eq',value=0),hits=[]))).encode()
            self.assertEqual(idx(VULNS),[])
            args=conn.return_value.request.call_args.args
            self.assertEqual(json.loads(args[2])['query'],{'match_all':{}})
            self.assertIn('allow_partial_search_results=false',args[1])
