
import json
from pathlib import Path


# Official MITRE ATT&CK Enterprise dataset
DATASET_PATH = Path(__file__).with_name("enterprise-attack.json")


def load_mitre_attack_data():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"MITRE dataset not found: {DATASET_PATH}"
        )

    with open(DATASET_PATH, "r", encoding="utf-8") as file:
        data = json.load(file)

    techniques = {}

    for item in data.get("objects", []):

        # Only load active MITRE attack techniques
        if item.get("type") != "attack-pattern":
            continue

        if item.get("revoked", False):
            continue

        if item.get("x_mitre_deprecated", False):
            continue

        # Find the official MITRE technique ID
        technique_id = None

        for reference in item.get("external_references", []):
            if reference.get("source_name") == "mitre-attack":
                technique_id = reference.get("external_id")
                break

        if not technique_id:
            continue

        # Extract tactics
        tactics = [
            phase.get("phase_name", "").replace("-", " ").title()
            for phase in item.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
        ]

        techniques[technique_id] = {
            "name": item.get("name", "Unknown"),
            "tactic": ", ".join(tactics) if tactics else "Unknown",
            "description": item.get("description", ""),
            "platforms": item.get("x_mitre_platforms", []),
            "is_subtechnique": item.get(
                "x_mitre_is_subtechnique", False
            )
        }

    return techniques


# Load the complete dataset
MITRE_ATTACK_DATA = load_mitre_attack_data()


def get_attack_techniques():
    return MITRE_ATTACK_DATA


def search_attack_technique(keyword):
    keyword = keyword.lower().strip()

    if not keyword:
        return []

    results = []

    for technique_id, details in MITRE_ATTACK_DATA.items():

        searchable_text = (
            technique_id + " " +
            details["name"] + " " +
            details["tactic"] + " " +
            details["description"] + " " +
            " ".join(details["platforms"])
        ).lower()

        if keyword in searchable_text:
            results.append({
                "id": technique_id,
                **details
            })

    return results


if __name__ == "__main__":
    print("MITRE ATT&CK Dataset Loaded Successfully!")
    print("Total active techniques:", len(MITRE_ATTACK_DATA))

    print("\nSearching for Phishing:")
    for technique in search_attack_technique("phishing")[:5]:
        print(technique["id"], "-", technique["name"])
