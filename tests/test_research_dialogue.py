import tempfile
import unittest
from pathlib import Path

from ctf_os.config import EngineConfig
from ctf_os.engine import research, research_dialogue


class LegacyResearchRecordsTests(unittest.TestCase):
    def test_legacy_conversations_are_read_only_and_project_scoped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = EngineConfig(root)
            for name in ("alpha", "beta"):
                research.create(config, name, root, "fixture")
            directory = research._directory(config, "alpha")
            state = research._load(directory)
            state["dialogues"] = {"old": {"turns": [{"id": "t1", "answer": "historic claim"}]}}
            research._save(directory, state)
            before = (directory / "state.json").read_bytes()
            self.assertEqual(research_dialogue.conversations(config, "alpha")["old"]["turns"][0]["answer"], "historic claim")
            self.assertEqual(research_dialogue.conversations(config, "beta"), {})
            self.assertEqual((directory / "state.json").read_bytes(), before)
            self.assertFalse((directory / ".dialogue-old.lock").exists())

    def test_search_and_pin_preserve_old_project_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = EngineConfig(root)
            research.create(config, "fixture", root, "v1")
            old = research.update(config, "fixture", "note", "historic evidence indigo-417")
            research.pin_record(config, "fixture", old["id"], remove=False)
            state = research.status(config, "fixture")
            self.assertIn(old["id"], state["context_pins"])
            self.assertEqual(research.get_record(config, "fixture", old["id"])["record"], old)
            self.assertEqual(research_dialogue.search_records(state, "indigo")[0][1], old)

    def test_removed_dialogue_commands_and_legacy_config(self):
        from ctf_os.cli import build_parser
        from ctf_os.config import load_config

        parser = build_parser()
        for command in ("ask", "dialogue"):
            with self.subTest(command=command), self.assertRaises(SystemExit):
                parser.parse_args(["research", command, "fixture"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".ctfos").mkdir()
            (root / ".ctfos" / "engine.toml").write_text(
                '[research]\nmodel = "legacy-model"\nimage = "ubuntu:24.04"\n'
            )
            config = load_config(root)
            self.assertEqual(config.research_image, "ubuntu:24.04")
            self.assertFalse(hasattr(config, "research_model"))
