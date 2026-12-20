import base64
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import bridge
import inventory33
import reconcile


class ConfigTests(unittest.TestCase):
    def test_credentials_and_ports(self):
        with tempfile.TemporaryDirectory() as td, patch('ssl.create_default_context'), \
                patch.dict(os.environ, WAZUH_USER='demo', INDEXER_PORT='9999', VIGIL_PORT='8888'):
            root = Path(td)
            (root/'wazuh-password').write_bytes(b'example-only\n')
            (root/'vigil-token').write_text('example-only\n')
            api = bridge.Bridge(root)
            expected = 'Basic ' + base64.b64encode(b'demo:example-only').decode()
            self.assertEqual(api.basic, expected)
            for reader in (inventory33.Index(root), reconcile.Index(root)):
                self.assertEqual(reader.auth, expected)
            with patch('bridge.request'), patch('http.client.HTTPConnection') as conn:
                api.vigil('jobs')
                self.assertEqual(conn.call_args.args, ('127.0.0.1', 8888))
            with patch('bridge.request'), patch('http.client.HTTPSConnection') as conn:
                api.search(0, 1)
                self.assertEqual(conn.call_args.args, ('127.0.0.1', 9999))

    def test_no_history(self):
        with sqlite3.connect(':memory:') as db:
            report, errors = reconcile.reconcile(db, None, {}, {}, 1)
            self.assertEqual(errors, 0)
            self.assertIn('No mapped CVEs', report)
