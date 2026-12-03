import http.client
from pathlib import Path
import tempfile
import threading
import unittest

from deploy.unified_gateway import Gateway
from http.server import ThreadingHTTPServer


class RootStaticTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.static = root / "static"
        (self.static / "windows").mkdir(parents=True)
        (self.static / "settings").mkdir()
        (self.static / "pro-assets").mkdir()
        (self.static / "index.html").write_text("root-entry", encoding="utf-8")
        (self.static / "windows" / "index.html").write_text("windows-entry", encoding="utf-8")
        (self.static / "settings" / "index.html").write_text("settings-entry", encoding="utf-8")
        (self.static / "pro-assets" / "logo.svg").write_text("<svg/>", encoding="utf-8")
        mode = root / "mode"
        mode.write_text("candidate", encoding="utf-8")
        Gateway.root = self.static.resolve()
        Gateway.mode = mode
        Gateway.upstream = {"candidate": 1, "compatibility": 1}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
        self.temp.cleanup()

    def request(self, path):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read().decode("utf-8")
        headers = dict(response.getheaders())
        connection.close()
        return response.status, headers, body

    def test_root_and_deep_links_serve_the_spa_without_react_prefix(self):
        for path, expected in [
            ("/", "root-entry"),
            ("/windows/", "windows-entry"),
            ("/windows", "windows-entry"),
            ("/settings/?tab=models", "settings-entry"),
            ("/search/?batch=controlled", "root-entry"),
            ("/pro-assets/logo.svg", "<svg/>"),
        ]:
            with self.subTest(path=path):
                status, _, body = self.request(path)
                self.assertEqual(200, status)
                self.assertEqual(expected, body)

    def test_legacy_react_links_redirect_and_preserve_the_query(self):
        status, headers, _ = self.request("/react/settings/?tab=models&batch=controlled")
        self.assertEqual(302, status)
        self.assertEqual("/settings/?tab=models&batch=controlled", headers["Location"])
        status, headers, _ = self.request("/react")
        self.assertEqual(302, status)
        self.assertEqual("/", headers["Location"])


if __name__ == "__main__":
    unittest.main()
