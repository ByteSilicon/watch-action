"""For the self-test: puts a marker into fields of an SBOM that must not be sent."""
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    doc = json.load(handle)
doc["metadata"]["authors"] = [{"name": "CANARY"}]
for part in doc["components"]:
    part.update(author="CANARY", description="CANARY", purl=part["purl"] + "?vcs_url=https://CANARY")
with open(path, "w", encoding="utf-8") as handle:
    json.dump(doc, handle)
