"""Static contracts of the native Windows workflow and its helpers."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLOWS = ROOT / ".github/workflows"
NATIVE = (FLOWS / "native-flight-windows-readiness.yml").read_text()
FETCH = (ROOT / "ci/fetch.ps1").read_text()
PWSH = os.environ.get("PWSH") or shutil.which("pwsh")


def native_step_script():
    """The inline pwsh of the native step, de-indented, exactly as the runner gets it."""
    lines = NATIVE.splitlines()
    step = next(i for i, l in enumerate(lines) if l.strip() == "id: native")
    start = next(i for i in range(step, len(lines)) if lines[i].strip() == "run: |")
    body = []
    for line in lines[start + 1 :]:
        if line.strip() and not line.startswith(" " * 10):
            break
        body.append(line[10:] if line.startswith(" " * 10) else "")
    return "\n".join(body)


class NativeWorkflow(unittest.TestCase):
    def test_unshield_comes_from_an_immutable_commit_with_bounded_retry(self):
        urls = re.findall(r"https://raw\.githubusercontent\.com/ScoopInstaller/Binary/([^/]+)/", NATIVE)
        self.assertTrue(urls)
        for ref in urls:
            self.assertRegex(ref, r"^[0-9a-f]{40}$")
        self.assertIn("ci/fetch.ps1", NATIVE)
        self.assertNotIn("Invoke-WebRequest", NATIVE)
        self.assertIn("-MaximumRetryCount", FETCH)

    def test_tool_failure_names_its_phase(self):
        for phase in ("unshield-download", "unshield-identity", "unshield-unpack", "ciphertext-identity"):
            self.assertIn("$stage = '" + phase + "'", NATIVE)
        self.assertIn("error_type=$_.Exception.GetType().Name", NATIVE)

    def test_release_ciphertext_is_checked_before_decryption(self):
        digest = "fec23cf04023dec36d9b1176c440507dc86feb79770bd8571e98f09ef2726d78"
        self.assertIn(digest, NATIVE)
        self.assertLess(NATIVE.index(digest), NATIVE.index("--decrypt"))
        self.assertIn("'release ciphertext identity differs'", NATIVE)

    def test_pickup_probe_is_selectable_and_replay_stays_default(self):
        self.assertIn("inputs.probe || 'replay'", NATIVE)
        self.assertIn("MIEL_PROBE: ${{ inputs.probe || 'replay' }}", NATIVE)
        self.assertIn("if ($probe -notin @('replay', 'pickup'))", NATIVE)

    def test_no_upload_or_release_write(self):
        self.assertNotIn("upload-artifact", NATIVE)
        self.assertNotRegex(NATIVE, r"gh release (upload|create|delete|edit)")

    def test_merging_to_master_starts_no_windows_job(self):
        beta = (FLOWS / "flight-beta.yml").read_text()
        job = beta.split("  windows-device:", 1)[1].split("  web-contract:", 1)[0]
        self.assertIn("if: github.event_name == 'workflow_dispatch'", job)


@unittest.skipUnless(PWSH, "PowerShell is not available")
class InlineScript(unittest.TestCase):
    def test_native_step_script_parses_before_a_runner_is_spent(self):
        script = native_step_script()
        self.assertIn("$finalResult | ConvertTo-Json", script)
        probe = (
            "$t=[IO.File]::ReadAllText($env:PROBE_FILE); $e=$null; $n=$null;"
            "[void][System.Management.Automation.Language.Parser]::ParseInput($t,[ref]$n,[ref]$e);"
            "if($e){ $e | ForEach-Object { 'PARSE ' + $_.Extent.StartLineNumber + ': ' + $_.Message }; exit 1 }; 'ok'"
        )
        # The extracted script goes to a temporary directory, never into the repository.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "native_step.ps1"
            path.write_text(script)
            done = subprocess.run(
                [PWSH, "-NoProfile", "-NonInteractive", "-Command", probe],
                env=dict(os.environ, PROBE_FILE=str(path)),
                capture_output=True, text=True, timeout=120,
            )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout.strip(), "ok")


if __name__ == "__main__":
    unittest.main()
