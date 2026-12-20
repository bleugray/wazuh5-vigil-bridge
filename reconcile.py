"""Read-only Wazuh 5 reconciliation companion for Vigil Bridge 3.1."""
import base64
import collections
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import sys
import time
from datetime import datetime, timezone

BASE = Path('/var/lib/vigil-bridge')
DAY = 86400
LIMIT = 2000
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
          'partial inventory or over 2000 results per agent')
    return [x['_source'] for x in h['hits']]


class Index:
    def __init__(self, creds):
        self.ctx = ssl.create_default_context(cafile=str(creds/'wazuh-ca.pem'))
        pw = (creds/'wazuh-password').read_bytes().rstrip(b'\r\n')
        self.auth = 'Basic ' + base64.b64encode((os.getenv('WAZUH_USER','vigil-reader')+':').encode() + pw).decode()

    def __call__(self, index, field, value):
        fields = ['wazuh.agent.name','wazuh.agent.id','state.modified_at']
        fields += (['host.os.build','host.os.display_version'] if index == SYSTEM else
                   ['package.name','package.version','vulnerability.id','vulnerability.severity'])
        body = dict(size=LIMIT, track_total_hits=True, _source=fields,
                    query={'term': {field: value}})
        conn = http.client.HTTPSConnection('127.0.0.1',int(os.getenv('INDEXER_PORT','9200')),context=self.ctx,timeout=15)
        try:
            conn.request('POST','/'+index+'/_search?allow_partial_search_results=false',
                         json.dumps(body), {'Authorization':self.auth,'Content-Type':'application/json'})
            r = conn.getresponse()
            check(r.status == 200, f'{index} HTTP {r.status}')
            return hits(json.load(r))
        finally:
            conn.close()


def load(db):
    history = collections.defaultdict(dict)
    for name, code, stamp in db.execute('SELECT host,cve,max(ts) FROM patches GROUP BY host,cve'):
        if CVE.fullmatch(code):
            history[name][code] = stamp
    notices = {}
    for token, stamp in db.execute('SELECT id,ts FROM notified'):
        code, name, reason = token.split('|')
        key = f'{token}|{stamp//(30*DAY)}'
        fid = 'wz5-patch-' + hashlib.sha256(key.encode()).hexdigest()[:40]
        notices.setdefault((name,code),[]).append((reason,fid))
        history[name].setdefault(code, stamp)
    return history, notices


def snapshot(search, name, now):
    check(name != 'unknown', 'missing host name')
    rows = search(SYSTEM,'wazuh.agent.name',name)
    check(len(rows)==1, 'missing or ambiguous system inventory')
    system = rows[0]
    agent = system['wazuh']['agent']
    aid = agent['id']
    check(agent['name']==name and isinstance(aid,str) and aid, 'invalid agent identity')
    osinfo = system['host']['os']
    modified = datetime.fromisoformat(system['state']['modified_at'])
    check(modified.tzinfo and modified.timestamp()<=now+60, 'invalid inventory timestamp')
    result = collections.defaultdict(list)
    for row in search(VULNS,'wazuh.agent.id',aid):
        a = row['wazuh']['agent']
        check(a['id']==aid and a['name']==name,'agent mismatch')
        v = row['vulnerability']
        code = v['id'].upper()
        check(CVE.fullmatch(code),'unrecognized vulnerability ID')
        pkg = row.get('package') or {}
        result[code].append([v['severity'],pkg.get('name'),pkg.get('version')])
    return aid, modified.timestamp(), osinfo.get('build'), result


def reconcile(db, search, history, notices, now):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS links(
      host TEXT,cve TEXT,reason TEXT,fid TEXT PRIMARY KEY,detected INTEGER);
    CREATE TABLE IF NOT EXISTS observations(
      host TEXT, agent TEXT, cve TEXT, status TEXT, since INTEGER,
      PRIMARY KEY(host, agent, cve));
    CREATE TABLE IF NOT EXISTS changes(
      ts INTEGER,host TEXT,agent TEXT,cve TEXT,previous TEXT,status TEXT);
    """)
    for (host,code), refs in notices.items():
        for reason, fid in refs:
            db.execute('INSERT OR IGNORE INTO links VALUES(?,?,?,?,?)',
                       (host,code,reason,fid,history[host][code]))
    notices = collections.defaultdict(list)
    for host, code, reason, fid, detected in db.execute('SELECT * FROM links'):
        notices[host,code].append((reason,fid))
        prior = history.setdefault(host,{})
        prior[code] = max(detected,prior.get(code,0))
    report = ['Inventory review | '+utc(now),
              'Scope: hosts in bridge history. Absence requires review. No Vigil changes.']
    errors = 0
    for name, prior in sorted(history.items()):
        try:
            aid, stamp, build, current = snapshot(search,name,now)
        except Exception as e:
            errors += 1
            report.append(f'UNKNOWN {name} | {type(e).__name__}: {str(e)[:150]}')
            continue
        report.append(f'\n{name} | agent {aid} | build {build} | system modified {utc(stamp)}'
                      f' | {len(current)} distinct CVEs in inventory')
        previous = dict(db.execute('SELECT cve,status FROM observations WHERE host=? AND agent=?',
                                   (name,aid)))
        other = db.execute('SELECT 1 FROM observations WHERE host=? AND agent<>? LIMIT 1',
                           (name,aid)).fetchone()
        waiting = collections.Counter()
        for code in sorted(set(prior)|set(current)|set(previous)):
            before = previous.get(code)
            if code in current:
                status = 'LISTED'
            elif other or not current or now-stamp > DAY or stamp <= prior.get(code,0):
                status = 'UNKNOWN'
            else:
                status = 'ABSENT_REVIEW'
            if before != status:
                db.execute('INSERT INTO changes VALUES(?,?,?,?,?,?)',
                           (now,name,aid,code,before,status))
                db.execute('INSERT OR REPLACE INTO observations VALUES(?,?,?,?,?)',
                           (name,aid,code,status,now))
            waiting[status] += 1
            details = json.dumps(current.get(code,[]),ensure_ascii=True)
            if status=='LISTED':
                report.append(f'  LISTED {code} {details}')
            for reason, fid in notices.get((name,code),[]):
                report.append(f'  {reason} {code} {status} {fid}')
        report.append('  '+json.dumps(waiting,sort_keys=True))
    report.append('\nLast 20 observed transitions (UTC, excluding initial observations)')
    for row in db.execute('SELECT ts,host,agent,cve,previous,status FROM changes '
                          'WHERE previous IS NOT NULL ORDER BY rowid DESC LIMIT 20'):
        report.append('  '+' '.join([utc(row[0]),*row[1:]]))
    if not history:
        report.append('No mapped CVEs in bridge history. See inventory for coverage.')
    return '\n'.join(report)+'\n',errors


def main():
    folder = Path(os.environ['STATE_DIRECTORY'])
    now = int(time.time())
    with sqlite3.connect(f'file:{BASE}/progress.db?mode=ro',uri=True) as source:
        source.execute('BEGIN')
        history, notices = load(source)
    search = Index(Path(os.environ['CREDENTIALS_DIRECTORY']))
    with sqlite3.connect(folder/'review.db') as db:
        report, errors = reconcile(db,search,history,notices,now)
    tmp = folder/'inventory.tmp'
    tmp.write_text(report)
    tmp.replace(folder/'inventory.txt')
    print(f'{len(history)} hosts, {errors} incomplete. Local report only.')
    return int(bool(errors))


if __name__ == '__main__':
    sys.exit(main())
