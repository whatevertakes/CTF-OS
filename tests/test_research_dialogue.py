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

    def test_pinned_old_evidence_and_explicit_reference_after_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = EngineConfig(root)
            research.create(config, "fixture", root, "v1")
            old = research.update(config, "fixture", "note", "historic evidence indigo-417")
            other = research.update(config, "fixture", "note", "separate reference")
            for i in range(20):
                research.update(config, "fixture", "note", f"recent record {i}")
            research.pin_record(config, "fixture", old["id"], remove=False)
            state = research.status(config, "fixture")
            session = {"role": "review", "turns": [
                {"id": f"turn-{i}", "question": "q", "answer": "x" * 800}
                for i in range(40)
            ]}
            audit = {}
            context = research_dialogue.build_context(
                state, session, f"Compare @{other['id']}", audit=audit,
            )
            self.assertIn("historic evidence indigo-417", context)
            self.assertEqual(audit["project_included"][old["id"]], "pinned")
            self.assertEqual(audit["project_included"][other["id"]], "explicit")
            self.assertIn("turn-0", audit["dialogue_excluded"])
            self.assertEqual(len(state["notes"]), 22)
            self.assertEqual(research.get_record(config, "fixture", old["id"])["record"], old)
            self.assertEqual(research_dialogue.search_records(state, "indigo")[0][1], old)
