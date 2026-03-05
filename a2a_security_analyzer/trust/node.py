"""
TrustGraph nodes: agents, tools, and host.

EntryPoints do not become nodes; they are evidence-bearing properties of an agent node
(or edge metadata). Multiple entrypoints for the same agent map to one agent node.
"""

from dataclasses import dataclass, field
from typing import Any

from a2a_security_analyzer.ir.entrypoint import Entrypoint

NodeKind = str  # "agent" | "tool" | "host"


@dataclass
class TrustNode:
    """A node in the trust graph: agent, tool, or host."""

    node_id: str
    kind: NodeKind  # "agent" | "tool" | "host"
    entrypoints: list[Entrypoint] = field(default_factory=list)
    """Entry points that belong to this node (evidence-bearing)."""
    evidence_labels: dict[str, str] = field(default_factory=dict)
    """Evidence key -> Verification level."""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __hash__(self) -> int:
        return hash(self.node_id)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, TrustNode):
            return NotImplemented
        return self.node_id == other.node_id

    def __str__(self) -> str:
        return f"{self.kind}({self.node_id})"
