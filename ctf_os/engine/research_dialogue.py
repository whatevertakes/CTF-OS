"""Read-only access to legacy research conversations and ledger search."""

import re

from ctf_os.config import EngineConfig
from ctf_os.engine import research


_FIELDS = {
    "hypotheses": ("id", "text", "status"),
    "observations": ("id", "text", "run_id", "stdout_sha256", "stderr_sha256"),
    "runs": ("id", "status", "exit_code", "image", "stdout_sha256", "stderr_sha256"),
    "notes": ("id", "text"),
    "turns": ("id", "question", "answer"),
}
_WORDS = re.compile(r"[^\W_]{2,}")


def _words(text: str) -> set[str]:
    return set(_WORDS.findall(text.casefold()))


def search_records(state: dict, question: str) -> list[tuple[str, dict]]:
    terms = _words(question)
    scored = []
    for section, entry in research.records(state):
        searchable = " ".join(
            str(entry.get(key, "")) for key in (*_FIELDS[section], "command")
        )
        score = len(terms & _words(searchable))
        if score:
            scored.append((score, section, entry))
    scored.sort(key=lambda item: item[0], reverse=True)
    return [(section, entry) for _, section, entry in scored]



def conversations(config: EngineConfig, project: str) -> dict:
    """Return historical conversations without creating locks or modifying state."""
    return research.status(config, project).get("dialogues", {})
