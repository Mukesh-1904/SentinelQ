from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Optional, List
import datetime

from database.postgres import get_connection
from database.neo4j import get_session

router = APIRouter(prefix="/api/threat", tags=["Correlation"])

class CorrelationEvent(BaseModel):
    source_type: str = Field(..., description="Type of event: 'network', 'endpoint', or 'ot'")
    event_name: str
    src_ip: str
    dst_ip: str
    threat_factor: float = Field(0.5, description="Initial risk probability between 0 and 1")
    details: Optional[dict] = None

class CorrelationPayload(BaseModel):
    events: List[CorrelationEvent]

@router.post("/correlate")
def correlate_threats(payload: CorrelationPayload):
    if len(payload.events) == 0:
        raise HTTPException(status_code=400, detail="Event list cannot be empty")
        
    # Correlation rules
    network_events = [e for e in payload.events if e.source_type.lower() == "network"]
    endpoint_events = [e for e in payload.events if e.source_type.lower() == "endpoint"]
    ot_events = [e for e in payload.events if e.source_type.lower() == "ot"]
    
    # Base weight aggregation
    risk_sum = sum([e.threat_factor for e in payload.events])
    avg_risk = risk_sum / len(payload.events)
    
    # 1. Multi-vector multiplier
    vectors_present = 0
    if len(network_events) > 0: vectors_present += 1
    if len(endpoint_events) > 0: vectors_present += 1
    if len(ot_events) > 0: vectors_present += 1
    
    # Boost factor based on multi-source mapping
    boost = 1.0
    if vectors_present == 2:
        boost = 1.25  # 25% boost if two vectors trigger
    elif vectors_present == 3:
        boost = 1.5   # 50% boost if all three vectors correlate
        
    correlated_score = min(avg_risk * 100.0 * boost, 100.0)
    correlated_score = round(correlated_score, 2)
    
    # Categorize severity
    if correlated_score < 30:
        severity = "LOW"
    elif correlated_score < 60:
        severity = "MEDIUM"
    elif correlated_score < 85:
        severity = "HIGH"
    else:
        severity = "CRITICAL"
        
    # 2. Persist Incident and Threat Path in DBs
    conn = get_connection()
    cur = conn.cursor()
    
    # Store aggregated incident
    cur.execute(
        """
        INSERT INTO incidents (title, attack_type, severity, threat_score, src_ip, dst_ip)
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            f"Correlated Multi-Vector Attack ({vectors_present} Vectors)",
            "Correlated Threat Vector",
            severity,
            correlated_score,
            payload.events[0].src_ip,
            payload.events[0].dst_ip
        )
    )
    incident_id = cur.fetchone()["id"]
    
    # Insert detailed log references
    for idx, event in enumerate(payload.events):
        cur.execute(
            """
            INSERT INTO threat_history (incident_id, threat_score, attack_type, src_ip, dst_ip, notes)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                incident_id,
                event.threat_factor * 100.0,
                f"Aggregated {event.source_type} Component",
                event.src_ip,
                event.dst_ip,
                f"Source: {event.source_type}. Event: {event.event_name}. Details: {str(event.details)}"
            )
        )
    
    conn.commit()
    cur.close()
    conn.close()
    
    # 3. Create correlation links in Neo4j attack graph
    try:
        with get_session() as session:
            # Create the CorrelatedIncident node
            session.run(
                """
                MERGE (c:CorrelatedIncident {id: $incident_id})
                SET c.threat_score = $score,
                    c.severity     = $severity,
                    c.timestamp    = timestamp()
                """,
                incident_id=f"CORR-{incident_id}",
                score=correlated_score,
                severity=severity
            )
            
            # Draw lines and relate sources
            for idx, event in enumerate(payload.events):
                session.run(
                    """
                    MERGE (a:Asset {ip: $src_ip})
                    MERGE (b:Asset {ip: $dst_ip})
                    MERGE (c:CorrelatedIncident {id: $incident_id})
                    CREATE (a)-[r:PART_OF_CORRELATION {
                        source_type: $source_type,
                        event: $event_name,
                        score: $score
                    }]->(c)
                    CREATE (c)-[:TARGETS]->(b)
                    """,
                    src_ip=event.src_ip,
                    dst_ip=event.dst_ip,
                    incident_id=f"CORR-{incident_id}",
                    source_type=event.source_type,
                    event_name=event.event_name,
                    score=event.threat_factor * 100.0
                )
    except Exception as ne:
        print(f"[Neo4j Error] Failed to update correlation graph: {ne}")
        
    return {
        "status": "success",
        "incident_id": incident_id,
        "correlated_score": correlated_score,
        "severity": severity,
        "active_vectors": vectors_present,
        "recommendation": "Isolate Endpoint and Inspect Ports" if severity in ["HIGH", "CRITICAL"] else "Monitor Traffic"
    }
