import tempfile
import unittest
from pathlib import Path

from ctf_os.config import EngineConfig
from ctf_os.engine import research, research_dialogue
from ctf_os.store.locks import FileLock


class ResearchDialogueTests(unittest.TestCase):
    def test_project_boundary_and_bounded_prior_turns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = EngineConfig(root)
            for name in ("alpha", "beta"):
                research.create(config, name, root, "fixture")
                research.update(config, name, "note", f"{name}-marker")
            session = {"role": "review", "turns": [
                {"id": str(i), "question": "question", "answer": "a" * 8000}
                for i in range(100)
            ]}
            context = research_dialogue.build_context(
                research.status(config, "alpha"), session, "Review notes.",
            )
            self.assertIn("alpha-marker", context)
            self.assertNotIn("beta-marker", context)
            self.assertIn('"id":"99"', context)
            self.assertNotIn('"id":"1"', context)
            self.assertLess(len(context.encode()), 6000)
            self.assertNotIn('"turns"', research_dialogue.conversations(config, "beta"))

    def test_duplicate_session_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = EngineConfig(root)
            research.create(config, "alpha", root, "fixture")
            directory = research._directory(config, "alpha")
            with FileLock(directory / ".dialogue-main.lock") as lock:
                lock.acquire()
                with self.assertRaisesRegex(research.ResearchError, "already open"):
                    research_dialogue.dialogue(
                        config, "alpha", "main", role=None, model=None, effort=None,
                    )
