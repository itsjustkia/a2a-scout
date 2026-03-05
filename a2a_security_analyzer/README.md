# A2A Scout: Static Analysis for Agent-to-Agent Trust and Authority Propagation

**A2A Scout** is a static and lightweight dynamic analyzer for multi-agent Agent-to-Agent (A2A) environments. It identifies plausible communication chains between agents and tools and reasons about **trust and authority propagation** along those chains to surface agent-chain vulnerabilities (e.g. confused deputy, proxy abuse).

---

## 1. Problem Statement

In multi-agent A2A systems, **message origin and authority are easily blurred or lost across hops**. A downstream component can cause a higher-privilege component (e.g. an orchestrator or host) to perform actions on its behalf, even when each local interaction appears legitimate. This is a form of **confused deputy** or **proxy abuse**: the system allows actions to be triggered based on message content without a durable, verified notion of message origin or authority preserved across the chain.

Security therefore depends not only on *what* is communicated, but on **who is authorized** to trigger what—i.e. on evidence of verification (tokens, signatures, binding to origin) at each hop.

---

## 2. Approach

We model **trust** as a pair \<*message*, *authority*\>, where *authority* is derived from verification evidence in code or configuration. The analyzer:

1. **Chain identification** — Discovers entry points and builds a graph of agents, tools, and the host; enumerates communication chains (message sends, tool calls, delegations) with a configurable depth bound.
2. **Evidence and labeling** — For each edge or interaction primitive, assigns a **verification level** from code/config evidence:
   - **Verified:** explicit verification (e.g. `verify()`, `validate_token()`, signature checks).
   - **Partially verified:** indirect only (e.g. OAuth in metadata, same-domain or transport assumptions).
   - **Unverified:** no evidence of verification.

Chains can then be analyzed for weak links (e.g. unverified edges that lead to privileged actions) and mapped to a vulnerability taxonomy (M1–M4 style: direct abuse, proxy via host, proxy via another agent, etc.).

---

## 3. Repository Structure

```
a2a_security_analyzer/
├── ir/                          # Intermediate representation
│   ├── entrypoint.py            # Entrypoint (path, kind, agent_id)
│   └── agent_ir.py              # AgentIR (per-agent summary for the graph)
├── scanner/
│   ├── entry_point_detector.py  # Detects entry files (agent.py, __main__.py, app/...)
│   └── agent_scanner.py         # Builds AgentIR (entrypoints + evidence + metadata)
├── evidence/
│   └── evidence_catalog.py      # Verification evidence → Verified | Partially Verified | Unverified
├── trust/
│   ├── node.py                  # TrustNode (agent | tool | host)
│   ├── edge.py                  # TrustEdge (message_send, tool_call, delegation; trust-labeled)
│   ├── graph.py                 # TrustGraph from AgentIRs + optional explicit edges
│   └── chains.py                # Chain enumeration (DFS/BFS, max-depth rule only)
├── run_scan.py                  # CLI: scan dirs → graph → enumerate chains
└── README.md
```

---

## 4. Usage

**Requirements:** Python 3.10+ (no heavy dependencies; uses only the standard library and `pathlib`).

From the repository root (or with `a2a_security_analyzer` on `PYTHONPATH`):

```bash
# Scan one or more agent directories
python -m a2a_security_analyzer.run_scan path/to/agent1 path/to/agent2 --max-depth 5

# With explicit edges (e.g. host → agent message_send)
python -m a2a_security_analyzer.run_scan ./host_dir ./agent_dir --edges host,agent1,message_send
```

Programmatic use:

```python
from pathlib import Path
from a2a_security_analyzer.scanner import AgentScanner
from a2a_security_analyzer.trust import TrustGraph, enumerate_chains

scanner = AgentScanner()
agent_irs = [scanner.scan(Path("path/to/agent")) for agent in agent_dirs]
graph = TrustGraph.from_agent_irs(agent_irs, explicit_edges=[("host", "agent1", "message_send")])
chains = enumerate_chains(graph, max_depth=10)
```

The scanner supports both flat agent layouts (e.g. ADK/CrewAI: `agent.py`, `agent_executor.py` at repo root) and nested layouts (e.g. LangGraph: `app/agent.py`, `app/agent_executor.py`).

---

## 5. Design Choices

- **Nodes** are agents, tools, or the host. Entry points do not create separate nodes; they contribute evidence attached to the corresponding agent (or edge).
- **Edges** are message sends, tool calls, or delegations; trust labels are derived from the evidence catalog (e.g. from the source agent’s verification evidence).
- **Chain enumeration** uses a single configurable rule so far: **max depth**. No semantic or “realistic chain” pruning yet (Phase 1: enumerate possibilities).

Host-specific parsing (e.g. inferring orchestration edges from the host’s `send_message` or tool invocations) and a rule engine for M1–M4 classification are planned extensions.

---

## 6. License and Citation

This project is research-oriented. If you build on or reference this work, we ask that you cite the repository and the A2A protocol/specification as appropriate.

---

## 7. Related Work and References

- **Agent-to-Agent (A2A) protocol** — [a2aproject](https://github.com/a2aproject) and related SDKs/samples.
- **Confused deputy and privilege escalation** in multi-agent systems; **trust and authority propagation** along delegation chains.
