def calculate_threat_score(prediction_results: dict, raw_payload: dict) -> dict:
    """
    Computes a normalized Threat Score (0-100) and threat severity level.
    
    Inputs:
    - prediction_results: output dict from preprocess_and_predict
    - raw_payload: original JSON payload containing src_ip, dst_ip, etc.
    """
    # 1. Base score derived from XGBoost classification & probabilities
    attack_prob = prediction_results.get("probability_attack", 0.0)
    is_attack = prediction_results.get("prediction", 0)
    
    # Base score starts around the probability * 70
    base_score = attack_prob * 70.0
    
    # 2. Adjustments based on protocol and service anomalies
    proto = str(raw_payload.get("proto", "")).lower()
    service = str(raw_payload.get("service", "")).lower()
    conn_state = str(raw_payload.get("conn_state", "")).upper()
    
    modifiers = 0.0
    
    # Suspicious services/protocols in OT/SCADA or network
    if service in ["dns", "ssl", "ssh"]:
        modifiers += 5.0
    elif service in ["http", "ftp"]:
        modifiers += 3.0
    elif service == "modbus":
        modifiers += 10.0 # OT/SCADA traffic is high-priority
        
    # Suspicious connection states (e.g. connection attempted, no reply, reset)
    if conn_state in ["S0", "RSTR", "RSTOS0"]:
        modifiers += 8.0
        
    # 3. Size-based modifiers (exfiltration or dos)
    src_bytes = float(raw_payload.get("src_bytes", 0) or 0)
    dst_bytes = float(raw_payload.get("dst_bytes", 0) or 0)
    total_bytes = src_bytes + dst_bytes
    
    if total_bytes > 1000000: # > 1MB
        modifiers += 7.0
        
    # Anomaly indicator from dataset
    weird_name = raw_payload.get("weird_name")
    if weird_name and weird_name != "0" and weird_name != "-":
        modifiers += 10.0
        
    # Combine and bound to 0-100
    final_score = base_score + modifiers
    
    # If model is 100% confident it's an attack, make sure it has a higher baseline
    if is_attack == 1:
        final_score = max(final_score, 65.0)
        
    # Ensure range 0 to 100
    final_score = min(max(final_score, 0.0), 100.0)
    final_score = round(final_score, 2)
    
    # 4. Severity classification
    if final_score < 30.0:
        severity = "LOW"
    elif final_score < 60.0:
        severity = "MEDIUM"
    elif final_score < 85.0:
        severity = "HIGH"
    else:
        severity = "CRITICAL"
        
    return {
        "threat_score": final_score,
        "severity": severity,
        "modifiers_applied": modifiers
    }
