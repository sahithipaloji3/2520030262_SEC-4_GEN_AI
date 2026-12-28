
import json
from pathlib import Path

dataset_path = Path(__file__).parent / "enterprise-attack.json"

with open(dataset_path, "r", encoding="utf-8") as file:
    data = json.load(file)

objects = data.get("objects", [])

techniques = [
    item for item in objects
    if item.get("type") == "attack-pattern"
    and not item.get("revoked", False)
    and not item.get("x_mitre_deprecated", False)
]

print("MITRE ATT&CK Dataset Loaded Successfully!")
print("Total objects:", len(objects))
print("Total active techniques:", len(techniques))

print("\nFirst 5 techniques:")
for technique in techniques[:5]:
    print(
        technique.get("name"),
        "-",
        technique.get("external_references", [{}])[0].get("external_id", "N/A")
    )
