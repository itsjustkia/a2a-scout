# A2A Scout — Security Analyzer

Static + lightweight dynamic analyzer for multi-agent A2A environments. It (1) identifies plausible communication chains between agents/tools and (2) reasons about trust/authority propagation along those chains to detect agent-chain vulnerabilities (M1–M4 taxonomy).

**Core problem:** Message origin/authority gets blurred or lost across hops, so a downstream component can cause a higher-privilege component to act (confused deputy / proxy abuse) even when each local interaction looks normal.

## Layout

```
a2a_security_analyzer/
├── ir/                    # IR types
│   ├── entrypoint.py      # Entrypoint (file/kind/agent_id)
│   └── agent_ir.py        # AgentIR (agent-level summary)
├── scanner/
│   ├── entry_point_detector.py   # Find entry points (agent.py, __main__.py, app/...)
│   └── agent_scanner.py          # Build AgentIR from detector + EvidenceCatalog
├── evidence/
│   └── evidence_catalog.py       # Verification labels: Verified / Partially Verified / Unverified
└── trust/
    ├── node.py            # TrustNode (agent / tool / host)
    ├── edge.py            # TrustEdge (message_send, tool_call, delegation)
    ├── graph.py           # TrustGraph from AgentIRs + optional explicit edges
    └── chains.py          # Chain enumeration (DFS/BFS, max depth only — Rule A)
```

## Usage

- **Scan agents:** Use `AgentScanner.scan(agent_root)` per agent directory. Supports both `agent_dir/app/` (LangGraph) and `agent_dir/*.py` (ADK/CrewAI) layouts.
- **Build graph:** `TrustGraph.from_agent_irs(agent_irs, explicit_edges=[...])`. Pass `(source_id, target_id, edge_kind)` for known message/tool/delegation edges (e.g. from host config).
- **Enumerate chains:** `enumerate_chains(graph, max_depth=10)` → list of paths (each path = list of node ids). Rule A only (max depth); no semantic pruning yet.

## Trust labeling

- **Verified:** explicit verification evidence (e.g. `verify()`, `validate_token()`, signature checks).
- **Partially Verified:** indirect only (OAuth in metadata, same-domain, transport assumption).
- **Unverified:** no evidence.

Trust is modeled as \<message, authority\>; authority comes from evidence against these rules.

## Next steps (from handoff)

- **Host-specific parsing:** Infer orchestration edges from host’s `send_message` / tool invocation (optional).
- **Rule engine:** M1–M4 classification and “realistic chain” pruning (later).
- **Confirm wording** with A2A docs for the “fundamental reason” sentence.
