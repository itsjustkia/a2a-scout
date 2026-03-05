"""
TrustGraph: graph of agents, tools, host with trust-labeled edges.

Built from AgentIR list + optional explicit edges (e.g. from host send_message config).
Nodes = agents, tools, host. Edges = message_send, tool_call, delegation, handoff.
"""

from collections import defaultdict

from a2a_security_analyzer.ir.agent_ir import AgentIR
from a2a_security_analyzer.trust.edge import TrustEdge
from a2a_security_analyzer.trust.node import TrustNode
from a2a_security_analyzer.evidence.evidence_catalog import (
    UNVERIFIED,
    PARTIALLY_VERIFIED,
    VERIFIED,
)


class TrustGraph:
    """
    Mutable graph of TrustNodes and TrustEdges.
    Input: list of AgentIR; optional list of (source_id, target_id, kind) for explicit edges.
    """

    def __init__(self) -> None:
        self._nodes: dict[str, TrustNode] = {}
        self._edges: list[TrustEdge] = []
        self._out_edges: dict[str, list[TrustEdge]] = defaultdict(list)
        self._in_edges: dict[str, list[TrustEdge]] = defaultdict(list)

    @property
    def nodes(self) -> list[TrustNode]:
        return list(self._nodes.values())

    @property
    def edges(self) -> list[TrustEdge]:
        return list(self._edges)

    def add_node(self, node: TrustNode) -> None:
        self._nodes[node.node_id] = node

    def add_edge(self, edge: TrustEdge) -> None:
        self._edges.append(edge)
        self._out_edges[edge.source_id].append(edge)
        self._in_edges[edge.target_id].append(edge)

    def get_node(self, node_id: str) -> TrustNode | None:
        return self._nodes.get(node_id)

    def successors(self, node_id: str) -> list[str]:
        return [e.target_id for e in self._out_edges.get(node_id, [])]

    def predecessors(self, node_id: str) -> list[str]:
        return [e.source_id for e in self._in_edges.get(node_id, [])]

    def out_edges(self, node_id: str) -> list[TrustEdge]:
        return list(self._out_edges.get(node_id, []))

    def in_edges(self, node_id: str) -> list[TrustEdge]:
        return list(self._in_edges.get(node_id, []))

    @classmethod
    def from_agent_irs(
        cls,
        agent_irs: list[AgentIR],
        explicit_edges: list[tuple[str, str, str]] | None = None,
        host_id: str = "host",
    ) -> "TrustGraph":
        """
        Build graph from AgentIR list.
        - Each AgentIR becomes one TrustNode (agent or host).
        - explicit_edges: optional [(source_id, target_id, edge_kind), ...]; trust for
          these edges is taken from source agent's evidence (worst label) or Unverified.
        """
        g = cls()
        for ir in agent_irs:
            kind = "host" if ir.agent_id.lower() == host_id else "agent"
            node = TrustNode(
                node_id=ir.agent_id,
                kind=kind,
                entrypoints=ir.entrypoints,
                evidence_labels=ir.evidence_labels,
                metadata=ir.metadata,
            )
            g.add_node(node)

        for src, tgt, edge_kind in explicit_edges or []:
            src_node = g.get_node(src)
            trust = UNVERIFIED
            if src_node and src_node.evidence_labels:
                levels = set(src_node.evidence_labels.values())
                if VERIFIED in levels:
                    trust = VERIFIED
                elif PARTIALLY_VERIFIED in levels:
                    trust = PARTIALLY_VERIFIED
            g.add_edge(
                TrustEdge(
                    source_id=src,
                    target_id=tgt,
                    kind=edge_kind,
                    trust_label=trust,
                )
            )
        return g
