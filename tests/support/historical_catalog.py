"""The shared catalog baseline for asset and consumer preservation tests."""
import json
from pathlib import Path
import subprocess


def historical_catalog():
    root = Path(__file__).resolve().parents[2]
    baseline = "bc7ab69d6e0089729c7113b58563f3f0f0186301"
    catalog = json.loads(subprocess.check_output(
        ["git", "show", baseline + ":src/kilix_content/catalog/plebian.json"], cwd=root
    ))
    # Compare the entire Needle 3 record using the rewritten provenance identity.
    needle3 = next(asset for asset in catalog["assets"] if asset["id"] == "needle3-kilix-commands")
    needle3["source"]["provenance"]["revision"] = "ce2fd4e9d86788608919e1cfb44a44eb461bcc46"
    return catalog
