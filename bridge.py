"""Local Wazuh 5 to Vigil 1.4.1. Standard library only."""
import base64
import collections
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import sqlite3
import ssl
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlencode

FIELDS = ["@timestamp", "wazuh.agent.id", "wazuh.agent.name", "wazuh.rule.id",
          "wazuh.rule.level", "wazuh.rule.title", *[f"wazuh.rule.mitre.{k}.{f}" for k in ("technique","subtechnique","tactic")
             for f in ("id","name")],
          "event.action", "event.category", "vulnerability.id", "package.name", "package.version", "source.ip", "destination.ip", "user.name"]
LEVELS = ["high", "critical"]
DAY = 86400
LIMIT = 500

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def items(value):
    return [x for x in (value if isinstance(value, list) else [value])
            if isinstance(x, str) and x.strip()]

# Only these fixed descriptions and typed metadata can leave the local parser.
POLICY = ('$f = Join-Path $env:TEMP ([IO.Path]::GetRandomFileName()); '
          'secedit /export /cfg $f; Get-Content $f | Select-String PasswordHistorySize; Remove-Item $f')
KNOWN = {POLICY, POLICY.replace('PasswordHistorySize', '"PasswordHistorySize"')}
CHECK = ("Exports local security policy, reads PasswordHistorySize and removes "
         "the temporary file. Consistent with a Wazuh SCA check. Launcher unverified.")
LOCAL_FIELDS = ["message", "event.original", "event.code", "event.provider", "process.pid"]
PS = "Microsoft-Windows-PowerShell"

def evidence(src):
    event = src.get("event") or {}
    if str(event.get("code")) != "4104" or event.get("provider") != PS:
        return {}
    out = dict(event_id=4104, provider=PS, script="withheld")
    pid = (src.get("process") or {}).get("pid")
    if type(pid) is int and 0 < pid <= 4294967295:
        out["pid"] = pid
    msg = src.get("message")
    if isinstance(msg, str) and len(msg) <= 131072:
        out["script_sha256"] = hashlib.sha256(msg.encode("utf-8", "replace")).hexdigest()
    xml = event.get("original")
    if not isinstance(xml, str) or len(xml) > 262144 or "<!" in xml:
        return out
    try:
        root = ET.fromstring(xml)
    except (ET.ParseError, ValueError, LookupError):
        return out
    system = root.find("{*}System")
    if system is None or system.findtext("{*}EventID") != "4104":
        return out
    security = system.find("{*}Security")
    sid = security.get("UserID", "") if security is not None else ""
    if re.fullmatch(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", sid):
        out["execution_sid"] = sid
        if sid == "S-1-5-18":
            out["account"] = "LocalSystem"
    data = root.findall("{*}EventData/{*}Data")
    fields = {d.get("Name"): d.text for d in data}
    if (len(fields) == len(data) and fields.get("MessageTotal") == "1"
            and fields.get("MessageNumber") == "1" and isinstance(msg, str)
            and msg == fields.get("ScriptBlockText") and msg.strip() in KNOWN):
        out["policy_check"] = "PasswordHistorySize"
        out["summary"] = CHECK
    return out

def selected(src, paths):
    result = {}
    for path in paths:
        obj, dest = src, result
        parts = path.split(".")
        for part in parts[:-1]:
            obj = obj.get(part) if isinstance(obj, dict) else None
            if obj is None:
                break
            dest = dest.setdefault(part, {})
        else:
            if isinstance(obj, dict) and parts[-1] in obj:
                value = obj[parts[-1]]
                if isinstance(value, str) or (isinstance(value, list)
                                              and all(isinstance(x,str) for x in value)):
                    dest[parts[-1]] = value
    return result


def convert(hit):
    local = hit["_source"]
    src = selected(local, FIELDS)
    ev = evidence(local)
    detail = ""
    if ev:
        src["powershell_evidence"] = ev
        detail = " | PowerShell 4104, script withheld"
        for k in ("pid","execution_sid","account"):
            if k in ev:
                detail += f" {k}={ev[k]}"
        detail += " | " + ev.get("summary", "Script purpose unverified")
    rule = src["wazuh"]["rule"]
    agent = src["wazuh"].get("agent") or {}
    ts = src["@timestamp"]
    require(datetime.fromisoformat(ts).tzinfo is not None, "missing time zone")
    require(rule["level"] in LEVELS and rule["id"] and rule["title"], "invalid rule")
    require(hit["_id"] and hit["_index"], "missing document identity")
    key = json.dumps([hit["_index"], hit["_id"]], separators=(",", ":"))
    fid = "wz5-" + hashlib.sha256(key.encode()).hexdigest()[:40]
    action = (src.get("event") or {}).get("action") or "unknown"
    techniques = [v for k in ("technique", "subtechnique")
                  for v in items(rule.get("mitre", {}).get(k, {}).get("id"))
                  if re.fullmatch(r"T[0-9]{4}(?:[.][0-9]{3})?",v)]
    hosts = items(agent.get("name"))
    return dict(finding_id=fid, external_id=fid, data_source="wazuh5",
                title=rule["title"], timestamp=ts, severity=rule["level"],
                description=f'{rule["title"]} | {action} | Wazuh rule {rule["id"]}{detail}',
                mitre_predictions=dict.fromkeys(items(techniques)),
                entity_context=dict(hostnames=hosts,
                    usernames=items((src.get("user") or {}).get("name")),
                    src_ips=items((src.get("source") or {}).get("ip")),
                    dest_ips=items((src.get("destination") or {}).get("ip"))),
                raw_data={"_index":hit["_index"], "_id":hit["_id"], "_source":src})

def request(conn, method, path, auth, body=None, mime="application/json"):
    try:
        conn.request(method, path, body, {"Authorization":auth, "Content-Type":mime})
        res = conn.getresponse()
        require(res.status == 200, f"{path} HTTP {res.status}")
        return json.load(res)
    finally:
        conn.close()

class Bridge:
    def __init__(self, directory):
        self.ctx = ssl.create_default_context(cafile=str(directory/"wazuh-ca.pem"))
        pw = (directory/"wazuh-password").read_bytes().rstrip(b"\r\n")
        self.basic = "Basic " + base64.b64encode((os.getenv("WAZUH_USER","vigil-reader")+":").encode()+pw).decode()
        self.token = "Bearer " + (directory/"vigil-token").read_text().strip()

    def vigil(self, path, body=None):
        return request(http.client.HTTPConnection("127.0.0.1",int(os.getenv("VIGIL_PORT","6987")),timeout=25),
                       "POST" if body else "GET", "/api/ingest/"+path, self.token,
                       body, "application/x-www-form-urlencoded")

    def search(self, start, end):
        query = {"size":LIMIT, "track_total_hits":True, "_source":FIELDS + LOCAL_FIELDS,
                 "sort":[{"@timestamp":"asc"}],
                 "query":{"bool":{"filter":[{"terms":{"wazuh.rule.level":LEVELS}},
                   {"range":{"@timestamp":{"gte":f"{start}000","lt":f"{end}000",
                                           "format":"epoch_millis"}}}]}}}
        return request(http.client.HTTPSConnection("127.0.0.1",int(os.getenv("INDEXER_PORT","9200")),context=self.ctx,
                       timeout=25), "POST","/wazuh-findings-v5-*/_search",
                       self.basic,json.dumps(query))

    def rows(self, start, end):
        data = self.search(start,end)
        shards = data["_shards"]
        require(data["timed_out"] is False and not data.get("terminated_early")
                and shards["failed"] == 0 and shards["successful"] == shards["total"]
                and shards["total"] > 0, "incomplete index search")
        total = data["hits"]["total"]
        require(total["relation"]=="eq", "inexact count")
        if total["value"] > LIMIT:
            require(end-start > 1, "over 500 hits in one second; checkpoint held")
            mid = (start+end)//2
            yield from self.rows(start,mid)
            yield from self.rows(mid,end)
            return
        hits = data["hits"]["hits"]
        require(len(hits)==total["value"], "truncated search")
        for hit in hits:
            yield convert(hit)

    def post(self, batch):
        payload = "\n".join(json.dumps(row,separators=(",",":")) for row in batch)
        stats = self.vigil("ingest-string",urlencode({"data":payload,"format":"jsonl",
                                                    "data_type":"finding"}))
        require(stats.get("success") is True and stats["findings_errors"]==0
                and stats["findings_total"]==len(batch)
                and stats["findings_imported"]+stats["findings_skipped"]==len(batch),
                "incomplete Vigil acknowledgement; retry needed")
        return stats["findings_imported"],stats["findings_skipped"]

def review(api, now):
    counts = collections.Counter()
    for row in api.rows(now-7*DAY, now):
        ev = row["raw_data"]["_source"].get("powershell_evidence")
        if not ev:
            continue
        counts["4104"] += 1
        if "policy_check" in ev:
            counts["policy_matches"] += 1
            if ev.get("account") == "LocalSystem":
                counts["system_matches"] += 1
            if counts["policy_matches"] <= 20:
                print(row["timestamp"], row["finding_id"], json.dumps(ev, sort_keys=True))
    print("review 7 days", dict(counts), "no Vigil writes")

CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,}\b",re.I)
KEV=Path("/var/lib/vigil-kev/kev.txt")
WATCH=Path("/etc/vigil-bridge-watch.txt")
FLAG=Path("/etc/vigil-bridge-split")

def catalog(now):
    # The scan cutoff is an integer captured before Wazuh returns results.
    # Compare the opened file's own timestamp with a fresh high-resolution clock.
    ids=set()
    problems=[]
    try:
        with KEV.open(encoding="ascii") as f:
            ids=set(f.read().splitlines())
            age=time.time()-os.fstat(f.fileno()).st_mtime
        if not 0 <= age < DAY:
            problems.append(f"cache age {age:.3f}s outside [0,86400)")
        if len(ids)<=1000 or not all(CVE.fullmatch(x) and x==x.upper() for x in ids):
            problems.append(f"invalid cache format or count ({len(ids)})")
    except (OSError,UnicodeError) as e:
        problems.append("KEV cache read error "+type(e).__name__)
    try:
        watch={line.split("#")[0].strip().upper() for line in WATCH.read_text().splitlines()}-{""}
        if any(not CVE.fullmatch(x) for x in watch):
            problems.append("invalid CVE in watchlist")
    except (OSError,UnicodeError) as e:
        watch=set()
        problems.append("watchlist read error "+type(e).__name__)
    if problems:
        print("KEV validation:", ", ".join(problems),flush=True)
    return ids,watch,not problems

def setup(db):
    db.execute("""CREATE TABLE IF NOT EXISTS patches(
        id TEXT PRIMARY KEY, ts INTEGER, host TEXT, pkg TEXT, cve TEXT, severity TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS notified(
        id TEXT PRIMARY KEY, ts INTEGER)""")

def clean(x):
    return re.sub(r'[^a-zA-Z0-9_.+@:/ ()-]', '_',str(x))[:100] if x else "unknown"

def record(db,row):
    src=row["raw_data"]["_source"]
    cves=set(CVE.findall(row["title"].upper()))
    for v in items(src.get("vulnerability",{}).get("id")):
        cves.update(CVE.findall(v.upper()))
    pkg=src.get("package",{})
    package=clean(pkg.get("name"))+" "+clean(pkg.get("version"))
    host=clean(src["wazuh"].get("agent",{}).get("name"))
    ts=int(datetime.fromisoformat(row["timestamp"]).timestamp())
    for cve in cves or {"UNMAPPED"}:
        db.execute("INSERT OR IGNORE INTO patches VALUES (?,?,?,?,?,?)",
                   (row["finding_id"]+":"+cve,ts,host,package,cve,row["severity"]))
    return bool(cves) and host!="unknown"

def summarize(db,now,feed,folder,deliver=None):
    ids,watch,fresh=feed
    lines=["High/critical vulnerability detections | Verify current exposure before patching",
           "Updated "+datetime.fromtimestamp(now,timezone.utc).isoformat(),
           "KEV cache: "+("current" if fresh else "UNAVAILABLE/STALE - check manually"),
           "Urgent checks use 30 days of retained observations. First import covers seven days."]
    groups=collections.defaultdict(set)
    for host,pkg,cve,level,ts in db.execute(
            "SELECT host,pkg,cve,severity,max(ts) FROM patches WHERE ts>=? GROUP BY host,pkg,cve,severity",
            (now-30*DAY,)):
        reason="KEV" if cve in ids else "WATCH" if cve in watch else None
        if reason:
            groups[(reason,cve)].add(host)
        if ts>=now-7*DAY:
            groups[("weekly",host,pkg,level)].add(cve)
    urgent=[]
    weekly=[]
    for key,values in sorted(groups.items()):
        if key[0]=="weekly":
            weekly.append(" | ".join(key[1:])+f" | {len(values)} IDs | "+", ".join(sorted(values)))
            continue
        reason,cve=key
        urgent.append(f"{reason} | {cve} | "+", ".join(sorted(values)))
        if deliver is None:
            continue
        for host in sorted(values):
            fid="wz5-patch-"+hashlib.sha256(f"{cve}|{host}|{reason}|{now//(30*DAY)}".encode()).hexdigest()[:40]
            token=f"{cve}|{host}|{reason}"
            if db.execute("SELECT 1 FROM notified WHERE id=? AND ts>?",(token,now-30*DAY)).fetchone():
                continue
            deliver([dict(finding_id=fid,external_id=fid,data_source="wazuh5",
                 title=f"Urgent patch review ({reason}) {cve}",severity="critical",
                 timestamp=datetime.fromtimestamp(now,timezone.utc).isoformat(),
                 description=f"{cve} on {host} matched "+("CISA KEV" if reason=="KEV" else "local vendor watchlist")+
                  ". Historical detection. Check current version and vendor mitigation now. No local compromise inferred.",
                 entity_context={"hostnames":[host]},raw_data={"cve":cve,"priority_source":reason})])
            with db:
                db.execute("INSERT OR REPLACE INTO notified VALUES (?,?)",(token,now))
    lines+=["",f"URGENT REVIEW ({len(urgent)} CVEs)",*urgent,"",
            "ROLLING 7 DAYS | host | package and version | severity | count | identifiers",*weekly]
    tmp=folder/"patch-summary.tmp"
    tmp.write_text("\n".join(lines)+"\n")
    tmp.replace(folder/"patch-summary.txt")
    with db:
        db.execute("DELETE FROM patches WHERE ts<?",(now-30*DAY,))
        db.execute("DELETE FROM notified WHERE ts<?",(now-30*DAY,))
    return len(urgent),len(weekly)

def seed(api,db,now,folder):
    setup(db)
    n=missing=0
    with db:
        for row in api.rows(now-7*DAY,now):
            if row["raw_data"]["_source"].get("event",{}).get("action")=="vulnerability-detected":
                n+=1
                missing+=int(not record(db,row))
    feed=catalog(now)
    urgent,groups=summarize(db,now,feed,folder)
    print("patch preview",n,"detections",missing,"unmapped",groups,"groups",urgent,"urgent CVEs",
          "KEV usable",feed[2],"no Vigil writes")
    require(feed[2],"KEV feed not ready")


def run(api, db, mode, now, folder=None):
    enabled=folder is not None and FLAG.exists()
    feed=catalog(now) if enabled else (set(),set(),False)
    if enabled:
        setup(db)
        if not feed[2]:
            print("WARNING: KEV/watch unavailable or stale. Original vulnerability routing restored.")
    require(mode in ("preview","pilot","sync"),"use preview, pilot or sync")
    require(isinstance(api.vigil("jobs"),list),"invalid Vigil jobs response")
    db.execute("CREATE TABLE IF NOT EXISTS seen(id TEXT PRIMARY KEY, completed INTEGER)")
    db.execute("CREATE TABLE IF NOT EXISTS progress(id INTEGER PRIMARY KEY, until_s INTEGER)")
    prev = db.execute("SELECT until_s FROM progress WHERE id=1").fetchone()
    start = prev[0]-900 if prev else now-7*DAY
    require(start<now and (not prev or prev[0]<=now),"check system clock")
    counts = collections.Counter()
    pending = []
    imported = skipped = 0
    def flush():
        nonlocal imported, skipped
        added, dup = api.post(pending)
        with db:
            db.executemany("INSERT OR IGNORE INTO seen VALUES (?,?)",
                           [(f["finding_id"],now) for f in pending])
        imported += added
        skipped += dup
        pending.clear()
    for row in api.rows(start,now):
        counts[row["severity"]] += 1
        action = row["raw_data"]["_source"].get("event") or {}
        if action.get("action")=="vulnerability-detected":
            counts["vulnerabilities"] += 1
            if enabled and mode=="sync":
                with db:
                    mapped=record(db,row)
                if mapped and feed[2]:
                    counts["patch_report"]+=1
                    continue
            if enabled and mode=="pilot" and feed[2]:
                continue
        for key in ("package","vulnerability"):
            row["raw_data"]["_source"].pop(key,None)
        if db.execute("SELECT 1 FROM seen WHERE id=?",(row["finding_id"],)).fetchone():
            continue
        counts["pending"] += 1
        if mode=="preview":
            continue
        pending.append(row)
        if mode=="pilot":
            break
        if len(pending)==10:
            flush()
    if pending:
        flush()
    if mode=="sync":
        with db:
            db.execute("INSERT OR REPLACE INTO progress VALUES (1,?)",(now,))
            db.execute("DELETE FROM seen WHERE completed < ?",(now-30*DAY,))
        if enabled:
            urgent,groups=summarize(db,now,feed,folder,api.post if feed[2] else None)
            counts.update({"urgent_cves":urgent,"patch_groups":groups})
    print(mode, "Vigil authenticated", dict(counts), "imported", imported, "duplicates", skipped)

if __name__=="__main__":
    state = Path(os.environ["STATE_DIRECTORY"])
    with (state/"lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        api = Bridge(Path(os.environ["CREDENTIALS_DIRECTORY"]))
        if sys.argv[1] == "review":
            review(api,int(time.time()))
            sys.exit(0)
        db = sqlite3.connect(state/"progress.db")
        try:
            if sys.argv[1]=="patches":
                seed(api,db,int(time.time()),state)
            else:
                run(api,db,sys.argv[1],int(time.time()),state)
        finally:
            db.close()
