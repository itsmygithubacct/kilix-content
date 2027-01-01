"""Pinned terms and change notice for the tuned Needle 2 panes model."""

from .generate import load_determinations, load_text_file
from .records import LicenseRecord

LICENCE_TEXT_IDS = {"needle2-kilix-panes": "debian/common-licenses/Apache-2.0"}


def generate_needle2_panes_records(directory):
    _, data, pin = load_determinations(
        directory, "determinations-needle2-panes.json", "determinations-needle2-panes.sha256"
    )
    if data.get("schema") != "kilix.license.needle2-panes-determination/v1" or len(data.get("records", [])) != 1:
        raise ValueError("unsupported Needle 2 panes determination")
    record = LicenseRecord.from_mapping(dict(data["records"][0], determinations_sha256=pin))
    authority = data["authority"]
    if (record.id not in LICENCE_TEXT_IDS or record.licence_text_id != LICENCE_TEXT_IDS[record.id]
            or record.licence_ids != ("Apache-2.0",) or record.text_sha256 != authority["licence_sha256"]):
        raise ValueError("unexpected Needle 2 panes licence")
    statements = [(item.id, item.text_sha256) for item in record.statements]
    if statements != [("modified-model", authority["modified_model_sha256"])]:
        raise ValueError("missing or changed Needle 2 model notice")
    for digest in (record.text_sha256, authority["modified_model_sha256"]):
        load_text_file(directory / "texts", digest, record.id)
    return [record]
