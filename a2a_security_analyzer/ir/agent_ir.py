"""Agent-level IR: summary of one agent for the TrustGraph builder."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from a2a_security_analyzer.ir.entrypoint import Entrypoint


@dataclass
class AgentIR:
    """Agent-level summary produced by AgentScanner."""

    agent_id: str
    """Logical agent identifier (e.g. directory name, 'host')."""

    root_path: Path
    """Root path of the agent directory (or host)."""

    entrypoints: list[Entrypoint] = field(default_factory=list)
    """All entry points discovered for this agent."""

    evidence_labels: dict[str, str] = field(default_factory=dict)
    """Evidence key -> Verification level: 'Verified' | 'Partially Verified' | 'Unverified'."""

    metadata: dict[str, Any] = field(default_factory=dict)
    """Extra metadata: port, endpoint_url, tools, files, etc."""

    def __str__(self) -> str:
        return f"AgentIR({self.agent_id}, entrypoints={len(self.entrypoints)})"
