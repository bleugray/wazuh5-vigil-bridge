"""Read-only Wazuh 5 package and KEV review, v3.3."""
import base64
import collections
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import time
from datetime import datetime, timezone

DAY = 86400
LIMIT = 10000
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,}')
SYSTEM = 'wazuh-states-inventory-system-*'
VULNS = 'wazuh-states-vulnerabilities-*'


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec='seconds')


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def hits(data):
    shards = data['_shards']
    check(data['timed_out'] is False and not data.get('terminated_early')
          and shards['total'] > 0 and shards['successful'] == shards['total']
          and shards['failed'] == 0, 'incomplete shard response')
    h = data['hits']
    check(h['total']['relation'] == 'eq' and h['total']['value'] == len(h['hits']),
          'partial inventory or over 10000 results per index pattern')
    return [x['_source'] for x in h['hits']]


class Index:
    def __init__(self, creds):
        self.ctx = ssl.create_default_context(cafile=str(creds/'wazuh-ca.pem'))
        pw = (creds/'wazuh-password').read_bytes().rstrip(b'\r\n')
        self.auth = 'Basic ' + base64.b64encode((os.getenv('WAZUH_USER','vigil-reader')+':').encode() + pw).decode()

    def __call__(self, index):
        fields = ['wazuh.agent.name','wazuh.agent.id','state.modified_at']
        fields += (['host.os.build','host.os.display_version'] if index == SYSTEM else
                   ['package.name','package.version','vulnerability.id','vulnerability.severity'])
        body = dict(size=LIMIT, track_total_hits=True, _source=fields,
                    query={"match_all": {}})
        conn = http.client.HTTPSConnection('127.0.0.1',int(os.getenv('INDEXER_PORT','9200')),context=self.ctx,timeout=15)
        try:
            conn.request('POST','/'+index+'/_search?allow_partial_search_results=false',
                         json.dumps(body), {'Authorization':self.auth,'Content-Type':'application/json'})
            r = conn.getresponse()
            check(r.status == 200, f'{index} HTTP {r.status}')
            return hits(json.load(r))
        finally:
            conn.close()


def feed(path, now):
    with path.open(encoding='ascii') as f:
        codes = set(f.read().splitlines())
        age = now - os.fstat(f.fileno()).st_mtime
    check(0 <= age < DAY, 'KEV cache stale or in future')
    check(len(codes)>1000 and all(CVE.fullmatch(x) for x in codes),'invalid KEV cache')
    return codes


def field(value):
    return json.dumps(str(value or 'unknown'), ensure_ascii=True)[1:-1].replace('|',r'\u007c')


def identity(row):
    agent = row['wazuh']['agent']
    aid, name = agent['id'], agent['name']
    check(all(isinstance(v,str) and v.strip() for v in (aid,name)), 'missing agent ID/name')
    return aid, name


levels = ['Critical','High','Medium','Low','Unknown']


def render(systems, vulnerabilities, kev, now):
    names = collections.defaultdict(set)
    records = collections.defaultdict(list)
    for row in systems:
        aid, name = identity(row)
        records[aid].append(row)
        names[aid].add(name)
    check(records, 'no visible system inventory')
    groups = collections.defaultdict(dict)
    by_agent = collections.defaultdict(dict)
    for row in vulnerabilities:
        aid, name = identity(row)
        names[aid].add(name)
        v = row['vulnerability']
        code = v['id'].upper()
        check(CVE.fullmatch(code), 'unrecognized CVE; review incomplete')
        level = str(v.get('severity')).title()
        rank = levels.index(level) if level in levels else 4
        pkg = row.get('package') or {}
        key = (aid, field(pkg.get('name')), field(pkg.get('version')))
        for bucket in (groups[key],by_agent[aid]):
            bucket[code] = min(rank,bucket.get(code,4))
    alerts, summary, packages, detail = [], [], [], []
    for aid in sorted(names):
        label = field(aid)+' '+', '.join(sorted(map(field,names[aid])))
        docs = records[aid]
        status = 'system record missing' if not docs else 'ambiguous identity'
        if len(docs)==1 and len(names[aid])==1:
            osinfo = docs[0].get('host',{}).get('os',{})
            status = 'build '+field(osinfo.get('build'))+' | system modified '+field(
                docs[0].get('state',{}).get('modified_at'))
        cv = by_agent[aid]
        counts = collections.Counter(cv.values())
        totals = ' '.join(f'{level}={counts[i]}' for i,level in enumerate(levels))
        summary.append(f'{label} | CVEs={len(cv)} KEV={len(kev.intersection(cv))} | {totals} | {status}'
                       + (' | NO VULNERABILITY ROWS - verify coverage' if not cv else ''))
        for code in sorted(kev.intersection(cv)):
            impacted = [f'{p} [{ver}]' for (a,p,ver),rows in sorted(groups.items())
                        if a==aid and code in rows]
            alerts.append(f'KEV | {label} | {code} | '+', '.join(impacted))
    def order(key):
        return (not bool(kev.intersection(groups[key])), min(groups[key].values()),key)
    for key in sorted(groups,key=order):
        aid, package, ver = key
        cv = groups[key]
        label = field(aid)+' '+', '.join(sorted(map(field,names[aid])))
        line = f'{label} | {package} [{ver}] | {levels[min(cv.values())]} | CVEs={len(cv)} KEV={len(kev.intersection(cv))}'
        packages.append(line)
        detail.append(line+' | '+', '.join(f'{c} ({levels[r]})' for c,r in sorted(cv.items())))
    header = [f'Inventory v3.3 | {utc(now)} | local only',
              f'{len(names)} agent IDs | {sum(map(len,by_agent.values()))} agent-CVE pairs | {len(groups)} package groups | {len(alerts)} KEV pairs',
              'Visible inventory only. Verify connectivity and inventory freshness before acting.',
              '', 'AGENTS',*summary,'','KEV MATCHES',*(alerts or ['None in returned rows'])]
    return '\n'.join(header+['','PACKAGES',*packages,'','CVE DETAIL',*detail])+'\n'


def main():
    folder = Path(os.environ['STATE_DIRECTORY'])
    tmp = folder/'inventory.tmp'
    dest = folder/'inventory.txt'
    try:
        search = Index(Path(os.environ['CREDENTIALS_DIRECTORY']))
        systems, vulns = search(SYSTEM), search(VULNS)
        now = time.time()
        report = render(systems,vulns,feed(Path('/var/lib/vigil-kev/kev.txt'),now),now)
        tmp.write_text(report)
        tmp.replace(dest)
        print(report.splitlines()[1])
    except Exception:
        tmp.write_text('INCOMPLETE '+utc(time.time())+' - check vigil-inventory.service journal\n')
        tmp.replace(dest)
        raise


if __name__ == '__main__':
    main()
