"""Content-minimization guard for AI operation records (AI-004, A03).

Runs before normalization. A record that carries prompt, response, instruction, reasoning or
secret content under any key is rejected whole: it is never normalized, stored or echoed. The
result names the offending key paths only, never their values.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from cdos.ai_assurance.inventory import FORBIDDEN_FIELD_NAMES

PROHIBITED_CONTENT_KEYS: Final = FORBIDDEN_FIELD_NAMES | frozenset(
    {
        "completion_text",
        "content",
        "context_text",
        "embedding",
        "embeddings",
        "instruction",
        "message",
        "message_text",
        "prompt_text",
        "response",
        "retrieved_text",
        "system_instruction",
        "tool_output",
        "user_input",
    }
)
MAX_GUARD_DEPTH: Final = 8
DEPTH_EXCEEDED: Final = "<depth_exceeded>"


def prohibited_paths(record: object) -> tuple[str, ...]:
    """Sorted key paths whose name is prohibited content (case-insensitive), at any depth.

    Lists are walked with ``[]`` in the path. Nesting beyond the bound is itself reported so an
    attacker cannot hide content below the walk limit.
    """
    found: set[str] = set()

    def walk(value: object, prefix: str, depth: int) -> None:
        if depth > MAX_GUARD_DEPTH:
            found.add(DEPTH_EXCEEDED)
            return
        if isinstance(value, Mapping):
            for key, item in value.items():
                name = str(key)
                path = f"{prefix}{name}"
                if name.strip().lower() in PROHIBITED_CONTENT_KEYS:
                    found.add(path)
                walk(item, f"{path}.", depth + 1)
        elif isinstance(value, list | tuple):
            for item in value:
                walk(item, f"{prefix.rstrip('.')}[].", depth + 1)

    walk(record, "", 0)
    return tuple(sorted(found))
