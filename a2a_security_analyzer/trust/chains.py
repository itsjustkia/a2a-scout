"""
Chain enumeration: DFS/BFS with max depth only (Rule A).

No semantic pruning, no "only realistic chains," no rule engine yet.
Phase 1: enumerate possibilities.
"""

from collections import deque

from a2a_security_analyzer.trust.graph import TrustGraph
from a2a_security_analyzer.trust.edge import TrustEdge


def enumerate_chains(
    graph: TrustGraph,
    max_depth: int = 10,
    start_node_ids: list[str] | None = None,
    use_bfs: bool = False,
) -> list[list[str]]:
    """
    Enumerate all chains (paths) in the trust graph up to max_depth.

    - max_depth: maximum path length (number of edges). Configurable (Rule A).
    - start_node_ids: if given, only start from these nodes; else start from every node.
    - use_bfs: if True use BFS, else DFS.

    Returns list of chains, each chain = list of node_ids in order [n0, n1, ..., nk].
    """
    if max_depth < 1:
        return []

    starts = start_node_ids if start_node_ids is not None else [n.node_id for n in graph.nodes]
    all_chains: list[list[str]] = []
    seen_paths: set[tuple[str, ...]] = set()

    for start in starts:
        if graph.get_node(start) is None:
            continue
        if use_bfs:
            _bfs_chains(graph, start, max_depth, seen_paths, all_chains)
        else:
            _dfs_chains(graph, start, max_depth, [], seen_paths, all_chains)

    return all_chains


def _dfs_chains(
    graph: TrustGraph,
    current: str,
    max_depth: int,
    path: list[str],
    seen: set[tuple[str, ...]],
    out: list[list[str]],
) -> None:
    path = path + [current]
    key = tuple(path)
    if key in seen:
        return
    seen.add(key)
    if len(path) >= 1:
        out.append(list(path))
    if len(path) > max_depth:
        return
    for next_id in graph.successors(current):
        _dfs_chains(graph, next_id, max_depth, path, seen, out)


def _bfs_chains(
    graph: TrustGraph,
    start: str,
    max_depth: int,
    seen: set[tuple[str, ...]],
    out: list[list[str]],
) -> None:
    # (current_node, path_so_far)
    queue: deque[tuple[str, list[str]]] = deque([(start, [start])])
    while queue:
        current, path = queue.popleft()
        key = tuple(path)
        if key in seen:
            continue
        seen.add(key)
        if path:
            out.append(list(path))
        if len(path) > max_depth:
            continue
        for next_id in graph.successors(current):
            queue.append((next_id, path + [next_id]))


def chains_with_edges(
    graph: TrustGraph,
    chains: list[list[str]],
) -> list[list[TrustEdge]]:
    """
    Map each chain (list of node ids) to the list of edges along that path.
    Useful for trust flow analysis (e.g. weakest link on the chain).
    """
    result: list[list[TrustEdge]] = []
    for path in chains:
        edges: list[TrustEdge] = []
        for i in range(len(path) - 1):
            src, tgt = path[i], path[i + 1]
            for e in graph.out_edges(src):
                if e.target_id == tgt:
                    edges.append(e)
                    break
        result.append(edges)
    return result
