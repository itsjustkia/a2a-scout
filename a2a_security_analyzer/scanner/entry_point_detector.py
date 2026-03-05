"""
EntryPointDetector: detect all entry points into the system.

Scans for files that can originate a message / delegation / task / tool call.
Supports:
- agent_dir/app/... (LangGraph-style)
- agent_dir/*.py (flat ADK/CrewAI-style)
Host is treated differently (orchestrator); special-casing can be added later.
"""

from pathlib import Path

from a2a_security_analyzer.ir.entrypoint import Entrypoint

# Key files that indicate an agent entry point (normal agents)
ENTRY_FILE_PATTERNS = (
    "__main__.py",
    "main.py",
    "agent.py",
    "agent_executor.py",
)


class EntryPointDetector:
    """Detects entry points under an agent root directory."""

    def __init__(
        self,
        entry_files: tuple[str, ...] = ENTRY_FILE_PATTERNS,
        look_under_app: bool = True,
    ) -> None:
        self.entry_files = set(entry_files)
        self.look_under_app = look_under_app

    def detect(self, agent_root: Path, agent_id: str | None = None) -> list[Entrypoint]:
        """
        Find all entry points under agent_root.

        - If agent_id is None, it is derived from agent_root.name.
        - Recurses into agent_root; for LangGraph-style layouts, also considers
          agent_root/app/ as a candidate (files there are relative to agent_root).
        """
        agent_root = agent_root.resolve()
        aid = agent_id if agent_id is not None else agent_root.name
        results: list[Entrypoint] = []

        # 1) Scan agent_root and immediate children for entry files
        for path in _iter_python_files(agent_root, max_depth=2):
            if path.name in self.entry_files:
                kind = _file_to_kind(path.name)
                results.append(Entrypoint(path=path, kind=kind, agent_id=aid))

        # 2) LangGraph-style: agent_dir/app/ may contain agent.py, agent_executor.py
        if self.look_under_app:
            app_dir = agent_root / "app"
            if app_dir.is_dir():
                for path in _iter_python_files(app_dir, max_depth=2):
                    if path.name in self.entry_files:
                        kind = _file_to_kind(path.name)
                        results.append(Entrypoint(path=path, kind=kind, agent_id=aid))

        return results


def _iter_python_files(root: Path, max_depth: int) -> list[Path]:
    """Yield .py files under root up to max_depth (0 = root only)."""
    out: list[Path] = []
    root = root.resolve()

    def walk(p: Path, depth: int) -> None:
        if depth > max_depth:
            return
        if p.is_file() and p.suffix == ".py":
            out.append(p)
            return
        if p.is_dir() and not p.name.startswith("."):
            for child in sorted(p.iterdir()):
                walk(child, depth + 1)

    walk(root, 0)
    return out


def _file_to_kind(filename: str) -> str:
    """Map entry filename to kind string."""
    base = filename.replace(".py", "")
    return "main" if base == "__main__" else base
