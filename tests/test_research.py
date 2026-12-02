"""Offline research ledger regression tests."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from ctf_os.config import EngineConfig
from ctf_os.engine.research import ResearchError, close, create, inventory, run, status, update, verify


class ResearchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "sample.c").write_text("int main(void) { return 0; }\n")
        self.config = EngineConfig(workspace_root=self.root)

    def test_record_and_close_without_finding(self):
        create(self.config, "sample", self.source, "v1.0.0")
        (self.source / "README.md").write_text("official local docs")
        catalog = inventory(self.config, "sample")
        self.assertIn("README.md", catalog["documents"])
        update(self.config, "sample", "note", "src/sample.c: entry point")
        update(self.config, "sample", "hypothesis", "input may overflow")
        with self.assertRaises(ResearchError):
            update(self.config, "sample", "observation", "confirmed", "unknown")
        closed = close(self.config, "sample", "No valid finding after review")
        self.assertEqual(closed["status"], "closed")
        self.assertEqual(closed["observations"], [])

    def test_run_evidence_and_tamper(self):
        create(self.config, "sample", self.source, "v1.0.0")
        config = replace(self.config, runtime=replace(self.config.runtime,
                         image_digest="sha256:" + "a" * 64))
        with patch("ctf_os.engine.research.subprocess.run") as call:
            call.return_value.returncode = 0
            record = run(config, "sample", ["sh", "-c", "true"], 10)
        argv = call.call_args.args[0]
        self.assertIn("none", argv)
        self.assertIn("readonly", argv[argv.index("--mount") + 1])
        self.assertEqual(record["status"], "passed")
        observation = update(config, "sample", "observation", "build passed", record["id"])
        self.assertEqual(observation["stdout_sha256"], record["stdout_sha256"])
        self.assertTrue(verify(config, "sample")["ok"])
        Path(record["stdout"]).write_text("changed")
        self.assertFalse(verify(config, "sample")["ok"])
        self.assertEqual(len(status(config, "sample")["runs"]), 1)


if __name__ == "__main__":
    unittest.main()
