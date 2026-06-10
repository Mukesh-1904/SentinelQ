from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field
from typing import Optional, List
import datetime
from bson import ObjectId

# Database modules
from database.mongodb import events as mongo_events, alerts as mongo_alerts, predictions as mongo_predictions
from database.postgres import get_connection
from database.neo4j import log_attack_graph

# Core logic modules
from services.inference import preprocess_and_predict
from services.threat_scorer import calculate_threat_score

router = APIRouter(prefix="/api/threat", tags=["Detection"])

# Helper class for JSON serialization of ObjectId
class PyObjectId(str):
    @classmethod
    def __get_validators__(cls):
        yield cls.validate

    @classmethod
    def validate(cls, v):
        if not ObjectId.is_valid(v):
            raise ValueError("Invalid objectid")
        return str(v)

class DetectionPayload(BaseModel):
    src_ip: Optional[str] = "192.168.1.50"
    src_port: Optional[int] = 80
    dst_ip: Optional[str] = "10.0.0.1"
    dst_port: Optional[int] = 502
    proto: Optional[str] = "tcp"
    service: Optional[str] = "modbus"
    duration: Optional[float] = 0.1
    src_bytes: Optional[int] = 120
    dst_bytes: Optional[int] = 80
    conn_state: Optional[str] = "S0"
    missed_bytes: Optional[int] = 0
    src_pkts: Optional[int] = 2
    src_ip_bytes: Optional[int] = 200
    dst_pkts: Optional[int] = 2
    dst_ip_bytes: Optional[int] = 160
    weird_name: Optional[str] = "0"
    weird_addl: Optional[str] = "0"
    weird_notice: Optional[str] = "0"
    
    # Allow extra fields for testing other dataset columns dynamically
    class Config:
        extra = "allow"

def process_threat_background(payload_dict: dict, prediction: dict, scoring: dict):
    """Logs the detected attack asynchronously into the databases."""
    try:
        # 1. Store Alert in MongoDB
        alert_doc = {
            "timestamp": datetime.datetime.utcnow(),
            "payload": payload_dict,
            "prediction": prediction,
            "threat_score": scoring["threat_score"],
            "severity": scoring["severity"]
        }
        alert_res = mongo_alerts.insert_one(alert_doc)
        mongo_alert_id = str(alert_res.inserted_id)
        
        # 2. Store Incident in PostgreSQL
        conn = get_connection()
        cur = conn.cursor()
        
        cur.execute(
            """
            INSERT INTO incidents (title, attack_type, severity, threat_score, src_ip, dst_ip, mongo_alert_id)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                f"Suspicious {scoring['severity']} Alert on Port {payload_dict.get('dst_port')}",
                "Ransomware/Anomaly" if prediction["prediction"] == 1 else "Anomaly",
                scoring["severity"],
                scoring["threat_score"],
                payload_dict.get("src_ip"),
                payload_dict.get("dst_ip"),
                mongo_alert_id
            )
        )
        incident_id = cur.fetchone()["id"]
        
        # Record threat history record
        cur.execute(
            """
            INSERT INTO threat_history (incident_id, threat_score, attack_type, src_ip, dst_ip, proto, notes)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                incident_id,
                scoring["threat_score"],
                "Ransomware" if prediction["prediction"] == 1 else "Suspicious Traffic",
                payload_dict.get("src_ip"),
                payload_dict.get("dst_ip"),
                payload_dict.get("proto"),
                f"System-generated threat event. Confidence: {prediction['probability_attack']:.4f}"
            )
        )
        
        conn.commit()
        cur.close()
        conn.close()
        
        # 3. Log into Neo4j Attack Graph
        log_attack_graph(
            incident_id=f"INC-{incident_id}",
            src_ip=payload_dict.get("src_ip", "Unknown"),
            dst_ip=payload_dict.get("dst_ip", "Unknown"),
            attack_type="Ransomware" if prediction["prediction"] == 1 else "Suspicious",
            threat_score=scoring["threat_score"]
        )
        print(f"[SOAR] Logged Threat Graph and database entries for incident #{incident_id}.")
        
    except Exception as e:
        print(f"[Error] Failed in background threat logger task: {e}")

@router.post("/detect")
def detect_threat(payload: DetectionPayload, background_tasks: BackgroundTasks):
    # Convert payload model to dict
    payload_dict = payload.dict()
    
    # 1. Run XGBoost Inference
    prediction = preprocess_and_predict(payload_dict)
    
    # 2. Calculate threat score and level
    scoring = calculate_threat_score(prediction, payload_dict)
    
    # Log everything raw in MongoDB Events and Predictions
    mongo_events.insert_one({
        "timestamp": datetime.datetime.utcnow(),
        "payload": payload_dict
    })
    
    mongo_predictions.insert_one({
        "timestamp": datetime.datetime.utcnow(),
        "prediction": prediction,
        "threat_score": scoring["threat_score"]
    })
    
    # Trigger background workflows if severe or model predicts attack (label=1)
    is_alert = (prediction["prediction"] == 1) or (scoring["threat_score"] >= 50.0)
    
    if is_alert:
        background_tasks.add_task(process_threat_background, payload_dict, prediction, scoring)
        
    return {
        "status": "success",
        "predicted_class": "Attack/Malicious" if prediction["prediction"] == 1 else "Normal",
        "is_alert": is_alert,
        "threat_score": scoring["threat_score"],
        "severity": scoring["severity"],
        "confidence": prediction["probability_attack"]
    }

@router.get("/alerts")
def get_alerts(limit: int = 20):
    """Retrieve active alerts from MongoDB."""
    alerts = []
    for item in mongo_alerts.find().sort("timestamp", -1).limit(limit):
        item["_id"] = str(item["_id"])
        if "timestamp" in item and isinstance(item["timestamp"], datetime.datetime):
            item["timestamp"] = item["timestamp"].isoformat()
        alerts.append(item)
    return {
        "status": "success",
        "count": len(alerts),
        "alerts": alerts
    }