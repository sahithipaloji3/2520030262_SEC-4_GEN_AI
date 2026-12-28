
import networkx as nx


def build_attack_graph(
    techniques,
    relationships=None,
    entities=None
):
    graph = nx.DiGraph()

    # Add MITRE ATT&CK technique nodes
    for technique in techniques:
        graph.add_node(
            technique["id"],
            name=technique["name"],
            tactic=technique["tactic"],
            node_type="MITRE_TECHNIQUE",
            verified=False
        )

    # Add User, Machine and IP Address nodes
    if entities:
        for entity in entities:
            entity_id = entity.get("id")
            entity_type = entity.get("type")

            if not entity_id or entity_type not in [
                "USER", "MACHINE", "IP_ADDRESS"
            ]:
                continue

            graph.add_node(
                entity_id,
                name=entity.get("name", entity_id),
                node_type=entity_type,
                verified=False
            )

    # Add relationships only between existing nodes
    if relationships:
        for relationship in relationships:
            source = relationship.get("source")
            target = relationship.get("target")

            if source in graph and target in graph:
                graph.add_edge(
                    source,
                    target,
                    relationship=relationship.get(
                        "description",
                        "Evidence-supported relationship"
                    )
                )

    return graph


def get_graph_summary(graph):
    return {
        "nodes": [
            {
                "id": node_id,
                **details
            }
            for node_id, details in graph.nodes(data=True)
        ],
        "edges": [
            {
                "source": source,
                "target": target,
                **details
            }
            for source, target, details in graph.edges(data=True)
        ],
        "total_nodes": graph.number_of_nodes(),
        "total_edges": graph.number_of_edges()
    }
