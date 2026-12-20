"""Topology graph and blast radius."""
from __future__ import annotations

import networkx as nx

from app.schemas import Topology


def build_graph(topology: Topology) -> nx.Graph:
    g = nx.Graph()
    g.add_nodes_from(topology.nodes)
    for a, b in topology.edges:
        if a in g and b in g:  # edges to unknown nodes are ignored
            g.add_edge(a, b)
    return g


def blast_radius(g: nx.Graph, compromised: list[str], hops: int = 2) -> list[str]:
    """Assets reachable from any compromised node within `hops` edges (inclusive)."""
    reach: set[str] = set()
    for node in compromised:
        if node in g:
            reach.update(nx.single_source_shortest_path_length(g, node, cutoff=hops).keys())
    return sorted(reach)


def ground_assets(claimed: list[str], g: nx.Graph) -> tuple[list[str], list[str]]:
    """Split model-claimed assets into those that exist in the extracted graph and those that do not."""
    kept = [a for a in claimed if a in g]
    dropped = [a for a in claimed if a not in g]
    return kept, dropped
