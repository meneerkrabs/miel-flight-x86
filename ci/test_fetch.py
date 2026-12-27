"""Download failures of ci/fetch.ps1, exercised against a local server that fails first."""

import http.server
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

CI = Path(__file__).resolve().parent
PWSH = os.environ.get("PWSH") or shutil.which("pwsh")
BODY = b"pinned bytes" * 256


class Flaky(http.server.BaseHTTPRequestHandler):
    plan = []  # one entry per request: an HTTP status, "reset" (no response) or 200
    seen = []

    def do_GET(self):
        kind = Flaky.plan.pop(0) if Flaky.plan else 200
        Flaky.seen.append(kind)
        if kind == "reset":
            self.connection.close()
            return
        self.send_response(kind)
        self.send_header("Content-Length", str(len(BODY) if kind == 200 else 0))
        self.end_headers()
        if kind == 200:
            self.wfile.write(BODY)

    def log_message(self, *args):
        pass


class Server:
    def __enter__(self):
        Flaky.plan, Flaky.seen = [], []
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Flaky)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return "http://127.0.0.1:%d/file.bin" % self.server.server_address[1]

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()


def attempts_of(text):
    m = re.search(r"attempts=(\d+)", text)
    return int(m[1]) if m else 0


@unittest.skipUnless(PWSH, "PowerShell is not available")
class Fetch(unittest.TestCase):
    def fetch(self, url, out, *extra):
        env = dict(os.environ, NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
        env.pop("GITHUB_STEP_SUMMARY", None)
        return subprocess.run(
            [PWSH, "-NoProfile", "-NonInteractive", "-File", str(CI / "fetch.ps1"),
             "-Url", url, "-Out", str(out), "-Attempts", "3", "-HttpRetries", "2", "-RetrySeconds", "1", *extra],
            env=env, capture_output=True, text=True, timeout=120,
        )

    def test_transient_server_errors_are_retried(self):
        with tempfile.TemporaryDirectory() as tmp, Server() as url:
            out = Path(tmp) / "file.bin"
            Flaky.plan = [503, 503]
            done = self.fetch(url, out)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(out.read_bytes(), BODY)
            self.assertIn("Fetch ok attempts=", done.stdout)
            self.assertEqual(Flaky.seen[-1], 200)

    def test_dropped_connections_get_fresh_attempts(self):
        with tempfile.TemporaryDirectory() as tmp, Server() as url:
            out = Path(tmp) / "file.bin"
            Flaky.plan = ["reset", "reset"]
            done = self.fetch(url, out)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(out.read_bytes(), BODY)
            self.assertEqual(Flaky.seen, ["reset", "reset", 200])
            self.assertTrue(1 <= attempts_of(done.stdout) <= 3, done.stdout)

    def test_persistent_failure_names_the_budget_and_leaves_no_file(self):
        with tempfile.TemporaryDirectory() as tmp, Server() as url:
            out = Path(tmp) / "file.bin"
            out.write_bytes(b"stale")
            Flaky.plan = [503] * 20
            done = self.fetch(url, out)
            self.assertNotEqual(done.returncode, 0)
            self.assertFalse(out.exists())
            self.assertIn("Fetch failed attempts=3 type=", done.stdout)
            self.assertNotIn("http://", done.stdout)

    def test_bad_budget_is_rejected_before_any_request(self):
        with tempfile.TemporaryDirectory() as tmp, Server() as url:
            done = self.fetch(url, Path(tmp) / "file.bin", "-Attempts", "0")
            self.assertNotEqual(done.returncode, 0)
            self.assertEqual(Flaky.seen, [])

    def test_retry_is_bounded_and_no_message_is_echoed(self):
        text = (CI / "fetch.ps1").read_text()
        self.assertIn("-MaximumRetryCount", text)
        self.assertNotIn(".Message", text)


if __name__ == "__main__":
    unittest.main()
