import unittest
from reconcile import *

class Test(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.executescript('create table patches(host,cve,ts);create table notified(id,ts);')
        self.now = int(datetime.fromisoformat('2025-01-01T20:30:00+00:00').timestamp())
        self.name='demo-workstation'
        self.codes=['CVE-2026-10001','CVE-2026-10002']
        for c in self.codes:
            self.db.execute('insert into patches values(?,?,?)',(self.name,c,self.now-7000))
            self.db.execute('insert into notified values(?,?)',(c+'|demo-workstation|KEV',self.now-6439))
        self.agent={'id':'042','name':self.name}
        self.system=[dict(wazuh=dict(agent=self.agent),host=dict(os=dict(build='10000.1234')),
                          state={'modified_at':'2025-01-01T20:00:00Z'})]
        self.rows=[self.row('CVE-2026-10003')]

    def row(self,c):
        return dict(wazuh=dict(agent=self.agent),vulnerability=dict(id=c,severity='Medium'),
                    package=dict(name='ExampleApp',version='2.1.0'))

    def run_report(self):
        return reconcile(self.db,lambda i,f,v:self.system if i==SYSTEM else self.rows,
                         *load(self.db),self.now)[0]

    def test_example(self):
        r=self.run_report()
        self.assertEqual(r.count('ABSENT_REVIEW wz5-patch-'),2)
        self.assertIn('LISTED CVE-2026-10003',r)
        self.assertIn('10000.1234',r)
        self.run_report()
        self.assertEqual(self.db.execute('select count(*) from changes').fetchone()[0],3)

    def test_empty_and_stale(self):
        self.now+=DAY
        self.assertIn('UNKNOWN wz5-',self.run_report())
        self.now-=DAY
        self.rows=[]
        self.assertIn('UNKNOWN wz5-',self.run_report())

    def test_missing_duplicate_denied(self):
        self.system*=2
        self.assertIn('UNKNOWN demo-workstation',self.run_report())
        self.system=[]
        self.assertIn('UNKNOWN demo-workstation',self.run_report())
        def denied(*args):
            raise ValueError('HTTP 403')
        self.assertIn('403',reconcile(self.db,denied,*load(self.db),self.now)[0])

    def test_return_after_history_cleanup(self):
        self.run_report()
        self.db.executescript('delete from patches;delete from notified;')
        self.rows.append(self.row(self.codes[0]))
        self.assertIn('ABSENT_REVIEW LISTED',self.run_report())

    def test_partial(self):
        data=dict(_shards=dict(total=1,successful=1,failed=0),timed_out=False,
                  hits=dict(total=dict(value=1,relation='eq'),hits=[]))
        with self.assertRaises(ValueError): hits(data)
        data['hits']['total']['value']=0
        self.assertEqual(hits(data),[])
        for k in ['terminated_early','timed_out']:
            with self.assertRaises(ValueError): hits(dict(data,**{k:True}))

    def test_identity(self):
        self.rows[0]['wazuh']={'agent':dict(id='043',name=self.name)}
        self.assertIn('agent mismatch',self.run_report())
