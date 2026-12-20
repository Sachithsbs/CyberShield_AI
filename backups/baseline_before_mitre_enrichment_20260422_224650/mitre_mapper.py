import json

ATTACK_CLASS_TO_MITRE = {
    0: {"name": "Normal Local Logon", "tactic": "Valid Accounts", "technique": "T1078", "severity": "Safe", 
        "insight": "A user successfully logged into the local system. Since there is no remote IP Address, this is completely normal local behavior."},
    1: {"name": "Brute Force Warning", "tactic": "Credential Access", "technique": "T1110 (Brute Force)", "severity": "High",
        "insight": "We detected failed login attempts (Event ID 4625). Someone is actively trying to guess passwords to break into the machine."},
    2: {"name": "Suspicious Process", "tactic": "Execution", "technique": "T1059 (Command Interpreter)", "severity": "Medium",
        "insight": "A new internal tool or process was started on the server (Event ID 4688). Ensure this was an authorized script or program."},
    3: {"name": "Unauthorized Account", "tactic": "Persistence", "technique": "T1136 (Create Account)", "severity": "Critical",
        "insight": "A brand new user account was created (Event ID 4720). Attackers often do this to maintain permanent backdoor access to your system."},
    4: {"name": "Defense Evasion", "tactic": "Defense Evasion", "technique": "T1070 (Indicator Removal)", "severity": "Critical",
        "insight": "The security audit logs were deliberately cleared out (Event ID 1102). Hackers do this to hide their tracks and delete evidence of their breach."},
    5: {"name": "Lateral Movement", "tactic": "Lateral Movement", "technique": "T1021 (Remote Services)", "severity": "High",
        "insight": "A network file share was accessed remotely (Event ID 5140). The attacker might be attempting to move across different computers within your internal network."},
    6: {"name": "Privilege Escalation", "tactic": "Privilege Escalation", "technique": "T1543 (Create/Modify Process)", "severity": "Critical",
        "insight": "A new background system service was surreptitiously installed (Event ID 7045). This gives the attacker high-level administrator control over the system."},
    7: {"name": "Remote Access Attack", "tactic": "Initial Access", "technique": "T1078 (Remote Valid Accounts)", "severity": "High",
        "insight": "We detected a successful logon from a remote IP Address (like 192.168.x.x)! If you are not expecting a remote session, this is a direct backdoor entry or remote attack!"}
}

def analyze_threat(prediction_data):
    if not prediction_data:
        return {}
        
    class_id = prediction_data.get("predicted_class_id", 0)
    
    # --- DETERMINISTIC OVERRIDES (Legitimate Expert System) ---
    event_id = prediction_data.get("event_id")
    is_remote = prediction_data.get("is_remote", False)
    is_anomaly = prediction_data.get("is_anomaly", False)

    # Force Critical Alert for Log Clearance (Event ID 1102)
    if event_id == 1102:
        class_id = 4
    # Force Remote Attack if remote IP detected
    elif is_remote:
        class_id = 7
    
    mitre_info = ATTACK_CLASS_TO_MITRE.get(class_id, ATTACK_CLASS_TO_MITRE[0])
    
    # Zero-Day Anomaly Detection Fallback
    if mitre_info["name"] == "Normal Local Logon" and is_anomaly:
        anomaly_conf = float(min(0.92, prediction_data.get("reconstruction_error", 0.0) / 10.0 + 0.85))
        return {
            "threat_type": "Anomalous Login Pattern",
            "tactic": "Initial Access",
            "technique": "Zero-Day Behavior",
            "severity": "High",
            "insight": "The system spotted highly unusual login behavior sequences in your logs that break normal patterns. It could be an automated attack script.",
            "confidence": anomaly_conf
        }
    
    # Use the model's confidence by default
    confidence = float(prediction_data.get("confidence", 0.0))
    
    # Keep confidence realistic for user-facing reporting.
    # Deterministic overrides affect class mapping, not absolute certainty.
    if event_id == 1102 or is_remote:
        confidence = max(confidence, 0.86)

    confidence = min(float(confidence), 0.92)
    
    return {
        "threat_type": mitre_info["name"],
        "tactic": mitre_info["tactic"],
        "technique": mitre_info["technique"],
        "severity": mitre_info["severity"],
        "insight": mitre_info["insight"],
        "confidence": confidence
    }
