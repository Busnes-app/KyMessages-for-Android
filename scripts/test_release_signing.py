"""Exercise the signing step of release.yml without keys."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SIGNING_STEP = "Sign Play bundle and GitHub/F-Droid APKs and verify signatures and certificate fingerprint"


def workflow_step(name):
    lines = (ROOT / ".github/workflows/release.yml").read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
    start = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |") + 1
    script = []
    for line in lines[start:]:
        if line and not line.startswith("          "):
            break
        script.append(line[10:])
    return "\n".join(script)


class SignedBundleTest(unittest.TestCase):
    """Runs the bundle check of the signing step against rows in jarsigner's own column format."""

    FINGERPRINT = "ab" * 32

    def check(self, flags):
        script = workflow_step(SIGNING_STEP)
        head = 'python3 - "${aab_out}" "${EXPECTED_CERT_SHA256}" <<\'PY\'\n'
        self.assertEqual(script.count(head), 1)
        block = script.split(head, 1)[1].split("\nPY\n", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sizes = {"small.pb": 628, "five.pb": 99999, "six.dex": 100000, "seven.dex": 2250224, "map file": 21702864}
            with zipfile.ZipFile(root / "app.aab", "w") as bundle:
                for name in sizes:
                    bundle.writestr(name, "x")
            rows = [f"{flags.get(name, 'sm')}    {size:>6} Wed Dec 31 19:00:00 EST 1969 {name}"
                    for name, size in sizes.items()]
            (root / "rows").write_text("\n".join(rows + ["", "jar verified.", ""]))
            (root / "bin").mkdir()
            for tool, body in (("jarsigner", f"cat '{root}/rows'"), ("keytool", f"echo 'SHA256: {self.FINGERPRINT}'")):
                (root / "bin" / tool).write_text(f"#!/bin/sh\n{body}\n")
                (root / "bin" / tool).chmod(0o755)
            return subprocess.run(
                [sys.executable, "-c", block, str(root / "app.aab"), self.FINGERPRINT],
                env=dict(os.environ, PATH=f"{root}/bin:{os.environ['PATH']}"), capture_output=True, text=True,
            )

    def test_reads_entries_of_every_size(self):
        result = self.check({})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("5 entries signed", result.stdout)

    def test_refuses_an_entry_that_is_not_signed(self):
        for name in ("small.pb", "seven.dex"):
            for flags in ("? ", "  ", " m"):
                result = self.check({name: flags})
                self.assertNotEqual(result.returncode, 0, (name, flags))
                self.assertIn(name, result.stderr)

    def test_apksigner_writes_no_extra_file(self):
        # With v4 on, apksigner leaves an .idsig beside each APK, and publishing accepts only the listed assets.
        script = workflow_step(SIGNING_STEP)
        self.assertEqual(script.count('"${apksigner}" sign'), 1)
        self.assertIn("--v4-signing-enabled false", script)


class TestBundleTest(unittest.TestCase):
    """A run with bundle_only leaves nothing public behind."""

    PUBLIC_STEPS = {
        "Attest build provenance",
        "Create tag, stage draft release, verify asset digests, and publish",
    }

    def test_only_the_public_steps_are_skipped(self):
        lines = (ROOT / ".github/workflows/release.yml").read_text().splitlines()
        skipped = {
            lines[i - 1].strip().removeprefix("- name: ")
            for i, line in enumerate(lines) if line.strip() == "if: ${{ !inputs.bundle_only }}"
        }
        self.assertEqual(skipped, self.PUBLIC_STEPS)
        # Whatever writes to the repository or to the public record belongs to those steps.
        step = None
        for line in lines:
            if line.startswith("      - "):
                step = line.strip().removeprefix("- name: ")
            if any(word in line for word in ("gh release create", "-X POST", "-X PATCH", "uses: actions/attest")):
                self.assertIn(step, self.PUBLIC_STEPS, line)


if __name__ == "__main__":
    unittest.main()
