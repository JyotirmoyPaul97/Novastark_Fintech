"""Module 9: Graph-Based Fraud Network Intelligence & GNN-style Risk Propagation."""

from __future__ import annotations

from typing import Any

import networkx as nx
from sqlalchemy.orm import Session

from app.db.models import FraudEntity, GraphEdge


class FraudGraphIntelligence:
    """
    Analyses relationships across UPI IDs, phone numbers, URLs, bank accounts, QR payloads,
    and scam campaigns. Explicitly separates `verified_evidence` from `suspected_correlation`.
    """

    def build_graph(self, db: Session) -> nx.Graph:
        G = nx.Graph()
        entities = db.query(FraudEntity).all()
        edges = db.query(GraphEdge).all()

        for ent in entities:
            G.add_node(
                ent.entity_id,
                entity_id=ent.entity_id,
                entity_type=ent.entity_type,
                label=ent.display_label,
                base_risk=ent.base_risk_score,
                propagated_risk=ent.propagated_risk_score,
                report_count=ent.report_count,
                verified_malicious=ent.verified_malicious,
                country=ent.country,
            )

        for edge in edges:
            if edge.source_entity_id in G and edge.target_entity_id in G:
                G.add_edge(
                    edge.source_entity_id,
                    edge.target_entity_id,
                    relation_type=edge.relation_type,
                    evidence_status=edge.evidence_status,
                    confidence=edge.confidence,
                )
        return G

    def propagate_gnn_risk(self, db: Session, iterations: int = 2, alpha: float = 0.45) -> dict[str, float]:
        """
        2-hop GNN-style message passing over entity graph:
        h_i^(k+1) = (1 - alpha) * h_i^(0) + alpha * weighted_mean(h_j^(k) for j in N(i))
        Verified evidence edges carry weight 1.0; suspected correlations carry 0.45 * confidence.
        """
        G = self.build_graph(db)
        if G.number_of_nodes() == 0:
            return {}

        base = {n: float(G.nodes[n]["base_risk"]) for n in G.nodes}
        curr = dict(base)

        for _ in range(iterations):
            nxt: dict[str, float] = {}
            for node in G.nodes:
                neighbors = list(G.neighbors(node))
                if not neighbors:
                    nxt[node] = base[node]
                    continue
                weighted_sum = 0.0
                weight_total = 0.0
                for nbr in neighbors:
                    edata = G.get_edge_data(node, nbr) or {}
                    status_w = 1.0 if edata.get("evidence_status") == "verified_evidence" else 0.45
                    w = status_w * float(edata.get("confidence", 0.6))
                    weighted_sum += w * curr[nbr]
                    weight_total += w
                nbr_msg = weighted_sum / weight_total if weight_total > 0 else base[node]
                nxt[node] = round(min(99.0, (1.0 - alpha) * base[node] + alpha * nbr_msg), 2)
            curr = nxt

        # Persist updated propagated risk scores
        entities = db.query(FraudEntity).all()
        for ent in entities:
            if ent.entity_id in curr:
                ent.propagated_risk_score = curr[ent.entity_id]
        db.commit()
        return curr

    def get_network_overview(self, db: Session, min_cluster_size: int = 2) -> dict[str, Any]:
        self.propagate_gnn_risk(db)
        G = self.build_graph(db)
        centrality = nx.degree_centrality(G) if G.number_of_nodes() > 1 else {n: 0.0 for n in G.nodes}

        clusters = []
        for idx, comp in enumerate(sorted(nx.connected_components(G), key=len, reverse=True), start=1):
            if len(comp) < min_cluster_size:
                continue
            sub = G.subgraph(comp)
            verified_edges = sum(1 for _, _, d in sub.edges(data=True) if d.get("evidence_status") == "verified_evidence")
            suspected_edges = sub.number_of_edges() - verified_edges
            avg_risk = round(sum(G.nodes[n]["propagated_risk"] for n in comp) / len(comp), 2)
            max_risk = round(max(G.nodes[n]["propagated_risk"] for n in comp), 2)
            hub_node = max(comp, key=lambda n: centrality.get(n, 0.0))
            clusters.append({
                "cluster_id": f"RING-{idx:03d}",
                "node_count": len(comp),
                "edge_count": sub.number_of_edges(),
                "verified_evidence_edges": verified_edges,
                "suspected_correlation_edges": suspected_edges,
                "avg_propagated_risk": avg_risk,
                "max_propagated_risk": max_risk,
                "hub_entity": G.nodes[hub_node]["label"],
                "hub_entity_type": G.nodes[hub_node]["entity_type"],
            })

        nodes = [
            {
                "id": n,
                "label": d["label"],
                "entity_type": d["entity_type"],
                "base_risk": d["base_risk"],
                "propagated_risk": d["propagated_risk"],
                "report_count": d["report_count"],
                "verified_malicious": d["verified_malicious"],
                "country": d["country"],
                "centrality": round(centrality.get(n, 0.0), 3),
            }
            for n, d in G.nodes(data=True)
        ]

        edges = [
            {
                "source": u,
                "target": v,
                "relation_type": d["relation_type"],
                "evidence_status": d["evidence_status"],
                "confidence": d["confidence"],
            }
            for u, v, d in G.edges(data=True)
        ]

        return {
            "summary": {
                "total_entities": G.number_of_nodes(),
                "total_relationships": G.number_of_edges(),
                "verified_evidence_edges": sum(1 for e in edges if e["evidence_status"] == "verified_evidence"),
                "suspected_correlation_edges": sum(1 for e in edges if e["evidence_status"] == "suspected_correlation"),
                "active_fraud_clusters": len(clusters),
            },
            "clusters": clusters,
            "nodes": nodes,
            "edges": edges,
        }
