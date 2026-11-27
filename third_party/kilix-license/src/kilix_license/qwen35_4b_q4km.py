"""Separately pinned terms for the Qwen3.5-4B Q4_K_M GGUF.

The file is the unsloth conversion named by requirement 14. Its stated
licence is Apache-2.0. The text shown is the Debian Apache-2.0 text already
carried by this authority (sha256 cfc7749b...). This module does not fetch
the weights and does not record an owner signature beyond that requirement.
"""
from .digest import sha256_hex, load_json_object
from .generate import load_pin, load_text_file
from .records import LicenseRecord

APACHE = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
LICENSOR = "Alibaba Cloud / Qwen"
LICENCE_TEXT_ID = "debian/common-licenses/Apache-2.0"
MODEL_ID = "qwen3.5-4b-q4km"
FILE_NAME = "Qwen3.5-4B-Q4_K_M.gguf"
MODEL_BYTES = 2_740_937_888
MODEL_SHA256 = "00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4"
PUBLISHER = "unsloth/Qwen3.5-4B-GGUF"
REVISION = "e87f176479d0855a907a41277aca2f8ee7a09523"
SOURCE = (
    "https://huggingface.co/unsloth/Qwen3.5-4B-GGUF/resolve/"
    + REVISION
    + "/"
    + FILE_NAME
)
CONTEXT = 32768
SCHEMA = "kilix.license.qwen35-4b-q4km-determination/v1"


def generate_qwen35_4b_q4km_records(directory):
    data = (directory / "determinations-qwen35-4b-q4km.json").read_bytes()
    pin = load_pin(directory, "determinations-qwen35-4b-q4km.sha256")
    if sha256_hex(data) != pin:
        raise ValueError("qwen3.5-4b-q4km determination pin mismatch")
    value = load_json_object(data, label="qwen3.5-4b-q4km determination")
    if value.get("schema") != SCHEMA or len(value.get("records", [])) != 1:
        raise ValueError("unsupported qwen3.5-4b-q4km determination")
    authority = value.get("authority") or {}
    if (authority.get("model") != MODEL_ID or authority.get("source") != SOURCE
            or authority.get("model_sha256") != MODEL_SHA256
            or authority.get("model_bytes") != MODEL_BYTES
            or authority.get("revision") != REVISION
            or authority.get("publisher") != PUBLISHER
            or authority.get("licence_sha256") != APACHE
            or authority.get("licensor") != LICENSOR):
        raise ValueError("unexpected qwen3.5-4b-q4km authority")
    record = LicenseRecord.from_mapping(dict(value["records"][0], determinations_sha256=pin))
    if record.id != MODEL_ID or record.licence_text_id != LICENCE_TEXT_ID:
        raise ValueError("unexpected qwen3.5-4b-q4km licence identity")
    if record.licence_ids != ("Apache-2.0",) or record.decision_class != "affirmative":
        raise ValueError("qwen3.5-4b-q4km must be an affirmative Apache-2.0 record")
    if record.licensor != LICENSOR or record.text_sha256 != APACHE:
        raise ValueError("qwen3.5-4b-q4km licence is not the Apache-2.0 text")
    if record.components or record.binding_conditions or record.advisories or record.statements:
        raise ValueError("unexpected qwen3.5-4b-q4km terms")
    load_text_file(directory / "texts", record.text_sha256, record.id)
    return [record]
