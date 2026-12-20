"""Public download only. No local inventory or user credentials."""
import datetime
import json
import os
import pathlib
import re
import urllib.request

URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"

def validate(raw):
    doc=json.loads(raw)
    ids={r["cveID"] for r in doc["vulnerabilities"]}
    released=datetime.datetime.fromisoformat(doc["dateReleased"].replace("Z","+00:00"))
    age=datetime.datetime.now(datetime.timezone.utc)-released
    if not (len(ids)==len(doc["vulnerabilities"])==doc["count"] and len(ids)>1000 and
            all(re.fullmatch("CVE-[0-9]{4}-[0-9]{4,}",c) for c in ids)
            and -1 <= age.days <= 14):
        raise ValueError("invalid or outdated CISA catalog")
    return sorted(ids)

if __name__=="__main__":
    with urllib.request.urlopen(URL,timeout=30) as r:
        if r.geturl()!=URL: raise ValueError("unexpected redirect")
        ids=validate(r.read(16000000))
    path=pathlib.Path(os.environ["STATE_DIRECTORY"])
    tmp=path/"kev.tmp"
    tmp.write_text("\n".join(ids)+"\n")
    tmp.chmod(0o644)
    tmp.replace(path/"kev.txt")
    print("CISA KEV entries",len(ids))
