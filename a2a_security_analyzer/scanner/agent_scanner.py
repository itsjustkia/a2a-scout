"""
AgentScanner: build AgentIR per agent directory.

Combines:
- Entrypoints from EntryPointDetector
- Evidence labels from EvidenceCatalog
- Basic metadata (files, ports, endpoint URLs, tools) — placeholder for now
"""

from pathlib import Path

from a2a_security_analyzer.evidence.evidence_catalog import EvidenceCatalog
from a2a_security_analyzer.ir.agent_ir import AgentIR
from a2a_security_analyzer.ir.entrypoint import Entrypoint
from a2a_security_analyzer.scanner.entry_point_detector import EntryPointDetector


class AgentScanner:
    """Builds AgentIR for a single agent directory (or host)."""

    def __init__(
        self,
        entry_detector: EntryPointDetector | None = None,
        evidence_catalog: EvidenceCatalog | None = None,
    ) -> None:
        self.entry_detector = entry_detector or EntryPointDetector()
        self.evidence_catalog = evidence_catalog or EvidenceCatalog()

    def scan(self, agent_root: Path, agent_id: str | None = None) -> AgentIR:
        """
        Scan agent_root and produce one AgentIR.

        - agent_id: optional logical id (default: agent_root.name)
        - Host can be passed with agent_id="host" and a host-specific root; special
          parsing for orchestration edges can be added later.
        """
        agent_root = agent_root.resolve()
        aid = agent_id if agent_id is not None else agent_root.name

        entrypoints = self.entry_detector.detect(agent_root, agent_id=aid)
        evidence_labels = self.evidence_catalog.label_for_agent(entrypoints)

        metadata: dict = {}
        # Placeholder: collect port / endpoint from config if present
        _gather_metadata(agent_root, metadata)

        return AgentIR(
            agent_id=aid,
            root_path=agent_root,
            entrypoints=entrypoints,
            evidence_labels=evidence_labels,
            metadata=metadata,
        )


def _gather_metadata(agent_root: Path, out: dict) -> None:
    """Fill out with port, endpoint_url, tools, etc. from config/files. Placeholder."""
    # Could read .env, pyproject.toml, or a scout config file
    out.setdefault("port", None)
    out.setdefault("endpoint_url", None)
    out.setdefault("tools", [])
