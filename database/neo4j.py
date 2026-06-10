from neo4j import GraphDatabase
from config import NEO4J_URI, NEO4J_USER, NEO4J_PASS

driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASS))


def get_session():
    return driver.session()


def create_attack_node(tx, node_id: str, attack_type: str, ip: str, threat_score: float):
    tx.run(
        """
        MERGE (a:AttackNode {node_id: $node_id})
        SET a.attack_type  = $attack_type,
            a.ip           = $ip,
            a.threat_score = $threat_score,
            a.updated_at   = timestamp()
        """,
        node_id=node_id, attack_type=attack_type, ip=ip, threat_score=threat_score,
    )


def create_threat_relationship(tx, src_ip: str, dst_ip: str, attack_type: str, threat_score: float):
    tx.run(
        """
        MERGE (src:Asset {ip: $src_ip})
        MERGE (dst:Asset {ip: $dst_ip})
        CREATE (src)-[r:ATTACKED_BY {
            attack_type  : $attack_type,
            threat_score : $threat_score,
            timestamp    : timestamp()
        }]->(dst)
        """,
        src_ip=src_ip, dst_ip=dst_ip,
        attack_type=attack_type, threat_score=threat_score,
    )


def log_attack_graph(incident_id: str, src_ip: str, dst_ip: str,
                     attack_type: str, threat_score: float):
    with get_session() as session:
        session.execute_write(create_attack_node, incident_id, attack_type, src_ip, threat_score)
        session.execute_write(create_threat_relationship, src_ip, dst_ip, attack_type, threat_score)


def close():
    driver.close()