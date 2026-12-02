"""Offline research ledger regression tests."""

import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from ctf_os.config import EngineConfig
from ctf_os.director.leases import LeaseBroker, LeaseError
from ctf_os.director.resources import ResourceVector
from ctf_os.engine.research import host_capacity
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
        config = replace(self.config, research_image_digest="sha256:" + "a" * 64)
        broker = LeaseBroker(self.root / "leases", host_capacity())
        with (
            patch("ctf_os.engine.research._broker", return_value=broker),
            patch("ctf_os.engine.research.subprocess.run") as call,
        ):
            call.return_value.returncode = 0
            call.side_effect = [
                subprocess.CompletedProcess([], 0, "b" * 64),
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0, ""),
            ]
            record = run(config, "sample", ["sh", "-c", "true"], 10, cpus=1, memory_gib=1)
        argv = call.call_args_list[0].args[0]
        self.assertIn("none", argv)
        self.assertIn("readonly", argv[argv.index("--mount") + 1])
        self.assertEqual(record["status"], "passed")
        observation = update(config, "sample", "observation", "build passed", record["id"])
        self.assertEqual(observation["stdout_sha256"], record["stdout_sha256"])
        self.assertTrue(verify(config, "sample")["ok"])
        Path(record["stdout"]).write_text("changed")
        self.assertFalse(verify(config, "sample")["ok"])
        self.assertEqual(len(status(config, "sample")["runs"]), 1)


    def test_durable_gpu_reservation_survives_owner_detach(self):
        path = self.root / "leases"
        first = LeaseBroker(path, host_capacity())
        second = LeaseBroker(path, host_capacity())
        request = ResourceVector(cpu=1, memory_mib=256, gpu=1)
        lease = first.acquire(request, timeout=0, owner="fixture", durable=True)
        self.assertIsNotNone(lease)
        lease.retain_for_recovery()
        self.assertIsNone(second.acquire(request, timeout=0))
        self.assertEqual(second.status().used, request)
        second.release_orphaned_durable(lease.lease_id, owner="fixture")
        replacement = second.acquire(request, timeout=0)
        self.assertIsNotNone(replacement)
        replacement.release()


    def test_idle_budget_resize_refuses_to_replace_live_reservations(self):
        path = self.root / "leases"
        small = ResourceVector(cpu=1, memory_mib=256)
        large = ResourceVector(cpu=2, memory_mib=512)
        old = LeaseBroker(path, small, resize_idle=True)
        lease = old.acquire(small, timeout=0, durable=True)
        self.assertIsNotNone(lease)
        with self.assertRaises(LeaseError):
            LeaseBroker(path, large, resize_idle=True)
        lease.release()
        current = LeaseBroker(path, large, resize_idle=True)
        self.assertEqual(current.status().capacity, large)
        with self.assertRaises(LeaseError):
            old.acquire(small, timeout=0)


if __name__ == "__main__":
    unittest.main()
