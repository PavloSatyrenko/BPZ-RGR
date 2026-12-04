from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

lock_path = Path(__file__).resolve().parent.parent / "NodeGoat" / "package-lock.json"
out_path = Path(__file__).resolve().parent.parent / "sbom_nodegoat.json"

lock = json.loads(lock_path.read_text(encoding="utf-8"))
components = []
seen = set()

if "packages" in lock:
    for pkg_path, info in lock["packages"].items():
        if not pkg_path:
            continue
        name = pkg_path.split("node_modules/")[-1]
        ver = info.get("version", "")
        if not name or not ver:
            continue
        key = (name, ver)
        if key in seen:
            continue
        seen.add(key)
        components.append({
            "type": "library",
            "name": name,
            "version": ver,
            "scope": "optional" if info.get("dev") else "required",
            "purl": f"pkg:npm/{name}@{ver}",
        })
else:
    for name, info in lock.get("dependencies", {}).items():
        ver = info.get("version", "")
        components.append({
            "type": "library",
            "name": name,
            "version": ver,
            "scope": "optional" if info.get("dev") else "required",
            "purl": f"pkg:npm/{name}@{ver}",
        })

sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
    "version": 1,
    "metadata": {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "component": {
            "type": "application",
            "name": lock.get("name", "owasp-nodejs-goat"),
            "version": lock.get("version", "1.3.0"),
        },
    },
    "components": components,
}
out_path.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
prod_count = sum(1 for c in components if c["scope"] == "required")
dev_count = sum(1 for c in components if c["scope"] == "optional")
print(f"SBOM generated: {len(components)} components (prod={prod_count}, dev={dev_count})")
