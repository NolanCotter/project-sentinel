from http.client import HTTPConnection
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from urllib.parse import urlencode

from policy import normalize, render, serve


class PolicyTests(unittest.TestCase):
    def test_render(self):
        text, nft, dns = render("domain ADS.example.org.\ntcp 192.0.2.0/24 443\nudp 2001:db8::/64 53", {"ads.example.org"})
        self.assertIn("ip saddr 192.0.2.0/24 tcp dport 443 counter drop", nft)
        self.assertIn("ip6 saddr 2001:db8::/64 udp dport 53 counter drop", nft)
        self.assertEqual(dns, "local=/ads.example.org/\n")
        self.assertEqual(render(text, set()), (text, nft, dns))

    def test_invalid(self):
        for bad in ["tcp 0.0.0.0/0 443", "domain a/b.net", "udp ::1 65536", "tcp 127.0.0.1 1;"]:
            with self.assertRaises(ValueError):
                normalize(bad)

    def test_save(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "blocklists").mkdir()
            (root / "blocklists/a.hosts").write_text("0.0.0.0 ads.example.com # ad\n127.0.0.1 localhost")
            with serve(root, 0) as server:
                t = Thread(target=server.serve_forever)
                t.start()
                try:
                    conn = HTTPConnection(server.authority, timeout=10)
                    for token, rules, status in [("bad", "", 403), (server.token, "domain a.net", 303),
                                                  (server.token, "domain x/y", 400)]:
                        conn.request("POST", "/", urlencode(dict(token=token, rules=rules)),
                                     {"Origin": "http://" + server.authority})
                        response = conn.getresponse()
                        self.assertEqual(response.status, status)
                        response.read()
                    self.assertEqual(server.file.read_text(), "domain a.net")
                    conn.request("GET", "/sentinel.conf")
                    self.assertEqual(conn.getresponse().read(), b"local=/a.net/\nlocal=/ads.example.com/\n")
                    conn.close()
                finally:
                    server.shutdown()
                    t.join()
