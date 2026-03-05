"""
TrustGraph edges: message sends, tool calls, delegation/handoff.

Trust labeling on edges is derived from evidence (EvidenceCatalog) attached to
the source/target or the interaction primitive.
"""

from dataclasses import dataclass
from typing import Any

EdgeKind = str  # "message_send" | "tool_call" | "delegation" | "handoff"


@dataclass(frozen=True)
class TrustEdge:
    """Directed edge in the trust graph."""

    source_id: str
    target_id: str
    kind: EdgeKind
    trust_label: str  # "Verified" | "Partially Verified" | "Unverified"
    metadata: dict[str, Any] | None = None

    def __str__(self) -> str:
        return f"{self.source_id} --[{self.kind},{self.trust_label}]--> {self.target_id}"
