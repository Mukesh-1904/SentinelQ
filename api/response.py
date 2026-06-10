from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import datetime

from database.postgres import get_connection

router = APIRouter(prefix="/api/threat", tags=["SOAR Response"])

class ActionRequest(BaseModel):
    incident_id: int
    action_type: str  # host_isolation, port_block, firewall_rule, plc_override
    target_host: str
    executed_by: str = "security_operator"

@router.post("/response")
def trigger_response_action(payload: ActionRequest):
    # Check if incident exists in PostgreSQL
    conn = get_connection()
    cur = conn.cursor()
    
    cur.execute("SELECT id, status FROM incidents WHERE id = %s", (payload.incident_id,))
    incident = cur.fetchone()
    
    if not incident:
        cur.close()
        conn.close()
        raise HTTPException(status_code=404, detail=f"Incident with ID {payload.incident_id} not found")
        
    # Simulate SOAR actions execution
    action_status = "success"
    result_detail = ""
    
    act_type = payload.action_type.lower()
    if act_type == "host_isolation":
        result_detail = f"Sent isolation command to Host {payload.target_host}. Port access revoked."
    elif act_type == "port_block":
        result_detail = f"Blocked incoming Port traffic matching host rules on {payload.target_host}."
    elif act_type == "firewall_rule":
        result_detail = f"Appended drop rules for IP {payload.target_host} to network firewalls."
    elif act_type == "plc_override":
        result_detail = f"Sent safe payload command override to PLC controller {payload.target_host} to prevent damage."
    else:
        action_status = "failed"
        result_detail = f"Action type '{payload.action_type}' is unknown or not supported."
        
    # Log Action to PostgreSQL
    cur.execute(
        """
        INSERT INTO response_actions (incident_id, action_type, target_host, status, executed_by, result)
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            payload.incident_id,
            payload.action_type,
            payload.target_host,
            action_status,
            payload.executed_by,
            result_detail
        )
    )
    action_id = cur.fetchone()["id"]
    
    # Update Incident status
    new_status = "mitigated" if action_status == "success" else "investigating"
    cur.execute(
        "UPDATE incidents SET status = %s, updated_at = NOW() WHERE id = %s",
        (new_status, payload.incident_id)
    )
    
    conn.commit()
    cur.close()
    conn.close()
    
    return {
        "status": "success" if action_status == "success" else "error",
        "action_id": action_id,
        "incident_id": payload.incident_id,
        "action_executed": payload.action_type,
        "target": payload.target_host,
        "execution_status": action_status,
        "output": result_detail,
        "incident_new_status": new_status
    }
