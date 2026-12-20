#!/usr/bin/env bash
# Only the CA path goes on the command line.
set -euo pipefail
set +x
[[ $# == 1 && -f $1 ]] || { echo 'Usage: bash credentials.sh /path/to/indexer-ca.pem'; exit 2; }
dir=/etc/vigil-connector
sudo -v
sudo test -f /usr/local/lib/vigil-bridge/.community-install
sudo test -d "$dir"
sudo /usr/bin/python3 -I - "$1" <<'PY'
from getpass import getpass
from pathlib import Path
import os, ssl, sys, tempfile
root = Path('/etc/vigil-connector')
ca = Path(sys.argv[1]).read_bytes()
if b'PRIVATE KEY' in ca:
    raise SystemExit('Expected a public CA certificate only')
ssl.create_default_context(cadata=ca.decode('ascii'))
with open("/dev/tty","w") as tty:
    pw = getpass('Indexer reader password: ',stream=tty)
    token = getpass('Vigil bearer token (without Bearer prefix): ',stream=tty).strip()
if not pw or not token or any(c.isspace() for c in token):
    raise SystemExit('Missing or invalid credential')
for name, data in [('wazuh-ca.pem',ca),('wazuh-password',pw.encode()),('vigil-token',token.encode('ascii'))]:
    with tempfile.NamedTemporaryFile(dir=root,delete=False) as f:
        f.write(data)
    os.replace(f.name,root/name)
PY
