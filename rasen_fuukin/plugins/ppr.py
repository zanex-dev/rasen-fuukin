"""Pure standard-library Personalized PageRank (PPR) for multi-hop tag diffusion."""

from __future__ import annotations

from collections.abc import Mapping
import math


def personalized_pagerank(
    adj: Mapping[str, Mapping[str, float]],
    seeds: Mapping[str, float],
    *,
    damping: float = 0.85,
    iters: int = 12,
) -> dict[str, float]:
    """Compute Personalized PageRank scores over a weighted directed graph.

    Args:
        adj: Adjacency map ``{src: {dst: weight}}`` with non-negative finite edge weights.
        seeds: Personalization seed weights ``{node: weight}`` with non-negative finite weights.
        damping: Random-walk continuation factor in ``[0.0, 1.0]``.
        iters: Number of power-iteration steps (non-negative integer).

    Returns:
        Mapping of reachable nodes with positive score sorted descending by score
        (ties broken deterministically by ascending node name).
    """
    if not isinstance(adj, Mapping):
        raise TypeError("adj must be a mapping")
    if not isinstance(seeds, Mapping):
        raise TypeError("seeds must be a mapping")
    if isinstance(damping, bool) or not isinstance(damping, (int, float)):
        raise TypeError("damping must be a float in [0.0, 1.0]")
    alpha = float(damping)
    if not math.isfinite(alpha) or not (0.0 <= alpha <= 1.0):
        raise ValueError("damping must be within [0.0, 1.0]")
    if isinstance(iters, bool) or not isinstance(iters, int) or iters < 0:
        raise ValueError("iters must be a non-negative int")

    # Validate and normalize personalization vector.
    clean_seeds: dict[str, float] = {}
    seed_weights: list[float] = []
    for node, raw_weight in seeds.items():
        if not isinstance(node, str):
            raise TypeError(f"Seed node {node!r} must be a string")
        if isinstance(raw_weight, bool) or not isinstance(raw_weight, (int, float)):
            raise TypeError(f"Seed weight for {node!r} must be numeric")
        weight = float(raw_weight)
        if not math.isfinite(weight) or weight < 0.0:
            raise ValueError(f"Seed weight for {node!r} must be finite and non-negative")
        if weight > 0.0:
            clean_seeds[node] = weight
            seed_weights.append(weight)

    seed_total = math.fsum(seed_weights)
    if seed_total <= 0.0:
        return {}

    personalization: dict[str, float] = {
        node: weight / seed_total for node, weight in clean_seeds.items()
    }

    # Collect full node set and validate positive outgoing transitions.
    nodes: set[str] = set(personalization.keys())
    pos_adj: dict[str, list[tuple[str, float]]] = {}
    out_sums: dict[str, float] = {}

    for src, neighbors in adj.items():
        if not isinstance(src, str):
            raise TypeError(f"Source node {src!r} must be a string")
        nodes.add(src)
        if not isinstance(neighbors, Mapping):
            raise TypeError(f"Adjacency entry for {src!r} must be a mapping")
        edges: list[tuple[str, float]] = []
        edge_weights: list[float] = []
        for dst, raw_w in neighbors.items():
            if not isinstance(dst, str):
                raise TypeError(f"Destination node {dst!r} must be a string")
            nodes.add(dst)
            if isinstance(raw_w, bool) or not isinstance(raw_w, (int, float)):
                raise TypeError(f"Edge weight ({src!r} -> {dst!r}) must be numeric")
            w = float(raw_w)
            if not math.isfinite(w) or w < 0.0:
                raise ValueError(
                    f"Edge weight ({src!r} -> {dst!r}) must be finite and non-negative"
                )
            if w > 0.0:
                edges.append((dst, w))
                edge_weights.append(w)
        total_w = math.fsum(edge_weights)
        if total_w > 0.0:
            pos_adj[src] = edges
            out_sums[src] = total_w

    dangling_nodes: list[str] = [node for node in nodes if node not in out_sums]

    rank: dict[str, float] = {node: personalization.get(node, 0.0) for node in nodes}

    for _ in range(iters):
        next_rank: dict[str, float] = {node: 0.0 for node in nodes}

        # Teleportation + dangling-node mass conservation back to personalization seeds.
        dangling_mass = math.fsum(rank[node] for node in dangling_nodes)
        seed_injection = (1.0 - alpha) + alpha * dangling_mass
        for seed_node, p_val in personalization.items():
            next_rank[seed_node] += seed_injection * p_val

        # Transition step along weighted outgoing edges.
        for src, edges in pos_adj.items():
            src_rank = rank[src]
            if src_rank == 0.0:
                continue
            factor = alpha * src_rank / out_sums[src]
            for dst, weight in edges:
                next_rank[dst] += factor * weight

        rank = next_rank

    positive_items = [(node, score) for node, score in rank.items() if score > 0.0]
    positive_items.sort(key=lambda item: (-item[1], item[0]))
    return dict(positive_items)


__all__ = ["personalized_pagerank"]
