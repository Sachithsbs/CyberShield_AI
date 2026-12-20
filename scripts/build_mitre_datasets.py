import csv
import json
import os
import urllib.request
from datetime import datetime, timezone

ENTERPRISE_ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
)


def normalize_tactic_name(phase_name: str) -> str:
    if not phase_name:
        return ""
    text = phase_name.strip().replace("-", " ")
    words = [w.capitalize() for w in text.split()]
    normalized = " ".join(words)

    # Keep standard ATT&CK display names used in enterprise matrix.
    replacements = {
        "Command And Control": "Command and Control",
        "Privilege Escalation": "Privilege Escalation",
        "Defense Evasion": "Defense Evasion",
        "Credential Access": "Credential Access",
        "Initial Access": "Initial Access",
        "Lateral Movement": "Lateral Movement",
        "Collection": "Collection",
        "Execution": "Execution",
        "Persistence": "Persistence",
        "Discovery": "Discovery",
        "Impact": "Impact",
        "Exfiltration": "Exfiltration",
        "Reconnaissance": "Reconnaissance",
        "Resource Development": "Resource Development",
    }
    return replacements.get(normalized, normalized)


def attack_id_from_external_refs(external_references):
    for ref in external_references or []:
        if ref.get("source_name") == "mitre-attack":
            external_id = (ref.get("external_id") or "").strip()
            if external_id.startswith("T"):
                return external_id
    return None


def fetch_enterprise_attack_stix():
    with urllib.request.urlopen(ENTERPRISE_ATTACK_URL, timeout=60) as response:
        data = response.read()
    return json.loads(data.decode("utf-8"))


def build_attack_tree(stix_bundle):
    objects = stix_bundle.get("objects", [])

    # First pass: collect technique objects and ATT&CK IDs.
    by_stix_id = {}
    by_attack_id = {}

    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue

        attack_id = attack_id_from_external_refs(obj.get("external_references", []))
        if not attack_id:
            continue

        by_stix_id[obj["id"]] = {
            "attack_id": attack_id,
            "name": obj.get("name", "Unknown"),
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            "parent_ref": obj.get("x_mitre_parent_attack_pattern_ref"),
            "tactics": [
                normalize_tactic_name(phase.get("phase_name", ""))
                for phase in obj.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            ],
        }
        by_attack_id[attack_id] = by_stix_id[obj["id"]]

    # Initialize tree with top-level techniques only.
    tree = {}
    for item in by_stix_id.values():
        if item["is_subtechnique"]:
            continue
        for tactic in sorted(set([t for t in item["tactics"] if t])):
            tree.setdefault(tactic, {})
            tree[tactic][item["attack_id"]] = {
                "name": item["name"],
                "subtechniques": [],
            }

    # Attach sub-techniques to their parents in each relevant tactic.
    for item in by_stix_id.values():
        if not item["is_subtechnique"]:
            continue
        parent = by_stix_id.get(item.get("parent_ref"))
        if not parent:
            continue

        parent_id = parent["attack_id"]
        child_id = item["attack_id"]

        candidate_tactics = set([t for t in item["tactics"] if t])
        if not candidate_tactics:
            candidate_tactics = set([t for t in parent["tactics"] if t])

        for tactic in sorted(candidate_tactics):
            if tactic not in tree:
                continue
            if parent_id not in tree[tactic]:
                continue
            subs = tree[tactic][parent_id]["subtechniques"]
            if child_id not in subs:
                subs.append(child_id)

    # Deterministic ordering for stable output.
    sorted_tree = {}
    for tactic in sorted(tree.keys()):
        sorted_tree[tactic] = {}
        for technique_id in sorted(tree[tactic].keys()):
            entry = tree[tactic][technique_id]
            sorted_tree[tactic][technique_id] = {
                "name": entry["name"],
                "subtechniques": sorted(entry["subtechniques"]),
            }

    return sorted_tree, by_attack_id


def preprocess_event_map(event_map_path, output_path, by_attack_id):
    with open(event_map_path, "r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    all_tactics_for_technique = {}
    for attack_id, info in by_attack_id.items():
        if info["is_subtechnique"]:
            continue
        tactic_set = set([t for t in info["tactics"] if t])
        if tactic_set:
            all_tactics_for_technique[attack_id] = sorted(tactic_set)

    out_rows = []
    for row in rows:
        technique = (row.get("ATTACK_Technique") or "").strip()
        tactic = (row.get("ATTACK_Tactic") or "").strip()

        technique_name = ""
        tactic_validated = ""

        if technique and technique in by_attack_id:
            info = by_attack_id[technique]
            technique_name = info["name"]
            possible_tactics = all_tactics_for_technique.get(technique, [])

            if not tactic and possible_tactics:
                tactic = possible_tactics[0]
            if possible_tactics:
                tactic_validated = str(tactic in possible_tactics)
            else:
                tactic_validated = ""

        out = dict(row)
        out["ATTACK_Tactic"] = tactic
        out["ATTACK_Technique_Name"] = technique_name
        out["ATTACK_Tactic_Validated"] = tactic_validated
        out_rows.append(out)

    fieldnames = list(rows[0].keys())
    if "ATTACK_Technique_Name" not in fieldnames:
        fieldnames.append("ATTACK_Technique_Name")
    if "ATTACK_Tactic_Validated" not in fieldnames:
        fieldnames.append("ATTACK_Tactic_Validated")

    with open(output_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(out_rows)


def main():
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    data_dir = os.path.join(repo_root, "data")
    os.makedirs(data_dir, exist_ok=True)

    print("[1/4] Downloading official MITRE ATT&CK enterprise STIX dataset...")
    stix_bundle = fetch_enterprise_attack_stix()

    print("[2/4] Building tactic -> technique -> sub-technique tree...")
    tree, by_attack_id = build_attack_tree(stix_bundle)

    tree_path = os.path.join(data_dir, "mitre_tree.json")
    with open(tree_path, "w", encoding="utf-8") as f:
        json.dump(tree, f, indent=2)

    metadata_path = os.path.join(data_dir, "mitre_tree_metadata.json")
    with open(metadata_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source": ENTERPRISE_ATTACK_URL,
                "tactics_count": len(tree),
                "techniques_count": sum(len(v) for v in tree.values()),
            },
            f,
            indent=2,
        )

    print("[3/4] Preprocessing EventID mapping using ATT&CK dataset...")
    event_map_path = os.path.join(data_dir, "eventid_attack_map.csv")
    preprocessed_map_path = os.path.join(data_dir, "eventid_attack_map_preprocessed.csv")

    if not os.path.exists(event_map_path):
        raise FileNotFoundError(f"Missing required input file: {event_map_path}")

    preprocess_event_map(event_map_path, preprocessed_map_path, by_attack_id)

    print("[4/4] Done")
    print(f"- Wrote tree: {tree_path}")
    print(f"- Wrote metadata: {metadata_path}")
    print(f"- Wrote preprocessed map: {preprocessed_map_path}")


if __name__ == "__main__":
    main()
