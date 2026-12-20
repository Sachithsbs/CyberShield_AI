import csv
import json
import os

ATTACK_CLASS_TO_MITRE = {
    0: {"name": "Normal Local Logon", "tactic": "Initial Access", "technique": "T1078", "severity": "Safe", 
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

TACTIC_PRIORITY = [
    "Initial Access",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Execution",
    "Lateral Movement",
    "Discovery",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
    "Reconnaissance",
    "Resource Development",
]


def _safe_float(value, default=0.0):
    try:
        return float(value)
    except Exception:
        return default


def _safe_int(value, default=None):
    try:
        return int(value)
    except Exception:
        return default


def _risk_to_severity(risk_score):
    if risk_score >= 0.9:
        return "Critical"
    if risk_score >= 0.7:
        return "High"
    if risk_score >= 0.4:
        return "Medium"
    return "Low"


def _clamp(value, low, high):
    return max(low, min(high, value))


def _calibrate_supervised_confidence(raw_confidence, mapped_risk=0.0, has_override=False):
    base = _clamp(_safe_float(raw_confidence, 0.0), 0.0, 1.0)
    # Compress extreme probabilities so UI confidence is less binary.
    calibrated = 0.35 + (0.60 * base)

    if mapped_risk > 0.0:
        calibrated += min(mapped_risk, 1.0) * 0.03

    if has_override:
        calibrated += 0.04

    return float(_clamp(calibrated, 0.35, 0.98))


def _calibrate_anomaly_confidence(reconstruction_error, anomaly_threshold, mapped_risk=0.0):
    err = max(0.0, _safe_float(reconstruction_error, 0.0))
    margin = max(0.0, err - anomaly_threshold)
    normalized = min(1.0, margin / 3.0)

    calibrated = 0.55 + (0.35 * normalized)
    if mapped_risk > 0.0:
        calibrated += min(mapped_risk, 1.0) * 0.08

    return float(_clamp(calibrated, 0.55, 0.97))


def _load_mitre_tree():
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    tree_path = os.path.join(root_dir, 'data', 'mitre_tree.json')
    if not os.path.exists(tree_path):
        return {}
    try:
        with open(tree_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        print(f"[WARNING] Could not load MITRE tree: {exc}")
        return {}


def _load_eventid_mapping():
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    preferred_map_path = os.path.join(root_dir, 'data', 'eventid_attack_map_preprocessed.csv')
    fallback_map_path = os.path.join(root_dir, 'data', 'eventid_attack_map.csv')

    map_path = preferred_map_path if os.path.exists(preferred_map_path) else fallback_map_path
    if not os.path.exists(map_path):
        return {}

    mapping = {}
    try:
        with open(map_path, 'r', encoding='utf-8') as f:
            for row in csv.DictReader(f):
                event_id = _safe_int(row.get('EventID'))
                if event_id is None:
                    continue
                mapping[event_id] = {
                    'category': (row.get('Category') or '').strip(),
                    'action': (row.get('Action') or '').strip(),
                    'technique': (row.get('ATTACK_Technique') or '').strip(),
                    'tactic': (row.get('ATTACK_Tactic') or '').strip(),
                    'risk_score': _safe_float(row.get('RiskScore'), 0.0)
                }
    except Exception as exc:
        print(f"[WARNING] Could not load EventID mapping: {exc}")

    return mapping


MITRE_TREE = _load_mitre_tree()
EVENTID_TO_ATTACK = _load_eventid_mapping()


def _lookup_technique_info(tactic, technique):
    if not tactic or not technique:
        return {}
    tactic_bucket = MITRE_TREE.get(tactic, {})
    technique_key = technique.split('(')[0].strip()
    info = tactic_bucket.get(technique_key, {})
    if info:
        return info

    # Fallback: search all tactics in case input tactic differs from where the
    # technique is cataloged in the local tree file.
    for _, bucket in MITRE_TREE.items():
        if technique_key in bucket:
            return bucket[technique_key]

    return {}


def _extract_technique_id(technique):
    if not technique:
        return ""
    return technique.split('(')[0].strip()


def _find_tactics_for_technique(technique_id):
    if not technique_id:
        return []
    matches = []
    for tactic, bucket in MITRE_TREE.items():
        if technique_id in bucket:
            matches.append(tactic)
    return matches


def _resolve_tactic_for_technique(preferred_tactic, technique):
    technique_id = _extract_technique_id(technique)
    if not technique_id:
        return preferred_tactic

    if preferred_tactic and technique_id in MITRE_TREE.get(preferred_tactic, {}):
        return preferred_tactic

    candidates = _find_tactics_for_technique(technique_id)
    if not candidates:
        return preferred_tactic

    for tactic in TACTIC_PRIORITY:
        if tactic in candidates:
            return tactic

    return candidates[0]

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
    mapped_event = EVENTID_TO_ATTACK.get(event_id, {})

    mapped_tactic = mapped_event.get('tactic') or mitre_info.get('tactic', '')
    mapped_technique = mapped_event.get('technique') or mitre_info.get('technique', '')
    mapped_tactic = _resolve_tactic_for_technique(mapped_tactic, mapped_technique)
    mapped_risk = _safe_float(mapped_event.get('risk_score'), 0.0)
    technique_info = _lookup_technique_info(mapped_tactic, mapped_technique)
    technique_name = technique_info.get('name') or 'Unknown Technique'
    technique_id = _extract_technique_id(mapped_technique)
    technique_display = f"{technique_id} ({technique_name})" if technique_id else mapped_technique
    subtechniques = technique_info.get('subtechniques', [])
    
    # Zero-Day Anomaly Detection Fallback
    # Guardrail: a single local successful logon (4624) should remain safe unless
    # there is explicit remote activity or a high-risk mapped signal.
    if mitre_info["name"] == "Normal Local Logon" and is_anomaly:
        if event_id == 4624 and not is_remote and mapped_risk <= 0.3:
            safe_conf = _calibrate_supervised_confidence(
                prediction_data.get("confidence", 0.0),
                mapped_risk=mapped_risk,
                has_override=False,
            )
            return {
                "event_id": event_id,
                "threat_type": "Normal Local Logon",
                "category": mapped_event.get('category', ''),
                "action": mapped_event.get('action', ''),
                "tactic": mapped_tactic or "Initial Access",
                "technique": technique_display or mapped_technique or "T1078",
                "technique_name": technique_name,
                "subtechniques": subtechniques,
                "risk_score": mapped_risk,
                "severity": "Safe",
                "insight": "A successful local logon was observed. The anomaly score alone is not enough to classify this as a threat in this context.",
                "confidence": safe_conf
            }

        anomaly_conf = _calibrate_anomaly_confidence(
            prediction_data.get("reconstruction_error", 0.0),
            anomaly_threshold=2.5,
            mapped_risk=max(mapped_risk, 0.9),
        )
        return {
            "event_id": event_id,
            "threat_type": "Anomalous Login Pattern",
            "tactic": mapped_tactic or "Initial Access",
            "technique": technique_display or "Zero-Day Behavior",
            "technique_name": technique_name,
            "subtechniques": subtechniques,
            "severity": "High" if mapped_risk < 0.9 else "Critical",
            "category": mapped_event.get('category', ''),
            "action": mapped_event.get('action', ''),
            "risk_score": max(mapped_risk, 0.9),
            "insight": "The system spotted highly unusual login behavior sequences in your logs that break normal patterns. It could be an automated attack script.",
            "confidence": anomaly_conf
        }
    
    # Use the model's confidence by default
    confidence = _calibrate_supervised_confidence(
        prediction_data.get("confidence", 0.0),
        mapped_risk=mapped_risk,
        has_override=(event_id == 1102 or is_remote),
    )

    severity = mitre_info["severity"]
    if mapped_risk > 0.0:
        severity = _risk_to_severity(mapped_risk)
        if event_id == 1102:
            severity = "Critical"
    
    return {
        "event_id": event_id,
        "threat_type": mitre_info["name"],
        "category": mapped_event.get('category', ''),
        "action": mapped_event.get('action', ''),
        "tactic": mapped_tactic or mitre_info["tactic"],
        "technique": technique_display or mapped_technique or mitre_info["technique"],
        "technique_name": technique_name,
        "subtechniques": subtechniques,
        "risk_score": mapped_risk,
        "severity": severity,
        "insight": mitre_info["insight"],
        "confidence": confidence
    }
