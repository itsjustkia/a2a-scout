"""Entrypoint IR: anything that can originate a message / delegation / task / tool call."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Entrypoint:
    """A single entry point into the system (file or callable that can originate messages)."""

    path: Path
    """Path to the file containing this entry point (e.g. agent.py, __main__.py)."""

    kind: str
    """Entry point kind: e.g. 'agent', 'main', 'agent_executor'."""

    agent_id: str
    """Logical agent identifier this entry point belongs to (e.g. directory name)."""

    def __str__(self) -> str:
        return f"Entrypoint({self.agent_id}!{self.kind}@{self.path})"
