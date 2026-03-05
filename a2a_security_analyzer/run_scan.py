#!/usr/bin/env python3
"""
Minimal runner: scan one or more agent directories, build TrustGraph, enumerate chains.

Usage (from repo root):
  python -m a2a_security_analyzer.run_scan [DIR...]

Example:
  python -m a2a_security_analyzer.run_scan a2a-samples/samples/python/agents/langgraph a2a-samples/samples/python/agents/crewai
"""

import argparse
import sys
from pathlib import Path

# Allow running from repo root without installing the package
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from a2a_security_analyzer.ir.agent_ir import AgentIR
from a2a_security_analyzer.scanner.agent_scanner import AgentScanner
from a2a_security_analyzer.trust.graph import TrustGraph
from a2a_security_analyzer.trust.chains import enumerate_chains


def main() -> None:
    parser = argparse.ArgumentParser(description="A2A Scout: scan agents, build graph, enumerate chains")
    parser.add_argument(
        "dirs",
        nargs="*",
        type=Path,
        help="Agent root directories to scan (default: one sample if none given)",
    )
    parser.add_argument("--max-depth", type=int, default=5, help="Max chain depth (default: 5)")
    parser.add_argument("--edges", type=str, nargs="*", help="Explicit edges as src,tgt,kind (e.g. host,agent1,message_send)")
    args = parser.parse_args()

    dirs = args.dirs
    if not dirs:
        # Default: scan langgraph and crewai samples if present
        repo = Path(__file__).resolve().parent.parent
        for name in ["langgraph", "crewai"]:
            p = repo / "a2a-samples" / "samples" / "python" / "agents" / name
            if p.is_dir():
                dirs.append(p)
        if not dirs:
            print("No directories given and no default agent dirs found. Pass agent roots as arguments.")
            sys.exit(1)

    scanner = AgentScanner()
    agent_irs: list[AgentIR] = []
    for d in dirs:
        d = d.resolve()
        if not d.is_dir():
            print(f"Skip (not a directory): {d}")
            continue
        ir = scanner.scan(d)
        agent_irs.append(ir)
        print(f"Scanned {d.name} -> {ir} (entrypoints={len(ir.entrypoints)}, evidence={list(ir.evidence_labels.items())})")

    explicit_edges: list[tuple[str, str, str]] = []
    if args.edges:
        for s in args.edges:
            parts = s.split(",")
            if len(parts) >= 3:
                explicit_edges.append((parts[0].strip(), parts[1].strip(), parts[2].strip()))

    graph = TrustGraph.from_agent_irs(agent_irs, explicit_edges=explicit_edges or None)
    print(f"\nGraph: {len(graph.nodes)} nodes, {len(graph.edges)} edges")
    chains = enumerate_chains(graph, max_depth=args.max_depth)
    print(f"Chains (max_depth={args.max_depth}): {len(chains)}")
    for c in chains[:20]:
        print(f"  {' -> '.join(c)}")
    if len(chains) > 20:
        print(f"  ... and {len(chains) - 20} more")


if __name__ == "__main__":
    main()
