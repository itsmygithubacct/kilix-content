"""Qwen3.5-4B Q4_K_M is one upstream GGUF under Apache-2.0 at the requirement pin."""
import copy
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from kilix_license.catalog import load_determined_records, load_determined_texts
from kilix_license.qwen35_4b_q4km import (
    APACHE, FILE_NAME, MODEL_BYTES, MODEL_ID, MODEL_SHA256, REVISION, SOURCE,
    generate_qwen35_4b_q4km_records,
)
from kilix_license.standard_policy import standard_policy_eligible

from fake_store import FakeStore
from first_use_fixture import FakeUpstream
from kilix_content import verified_packaged_catalog
from kilix_content.first_use import install_with_agreement, present_asset
from kilix_content.install import Installer
from kilix_content.model import AssetSpec, CatalogError

ROOT = Path(__file__).resolve().parents[1]
NOTICE = 11358


def _raw():
    catalog = json.loads((ROOT / "src/kilix_content/catalog/plebian.json").read_bytes())
    return next(asset for asset in catalog["assets"] if asset["id"] == MODEL_ID)


class Qwen35Q4kmAssetTests(unittest.TestCase):
    def setUp(self):
        self.records = load_determined_records()
        self.record = self.records.by_id(MODEL_ID)

    def test_pinned_gguf_and_apache_record(self):
        spec = verified_packaged_catalog().require_asset(MODEL_ID)
        self.assertEqual((spec.provider, spec.consumer_schema), ("kilix-llm", "kilix.llm.models/v1"))
        self.assertEqual(spec.source_mode, "upstream-files")
        self.assertEqual(spec.version, REVISION)
        self.assertEqual((spec.provenance_project, spec.provenance_revision),
                         ("unsloth/Qwen3.5-4B-GGUF", REVISION))
        self.assertEqual(spec.provenance_url, SOURCE)
        self.assertEqual(spec.download_bytes, MODEL_BYTES)
        self.assertEqual(spec.installed_bytes, MODEL_BYTES + NOTICE)
        self.assertEqual([(item.path, item.url) for item in spec.fetch], [(FILE_NAME, SOURCE)])
        weight = next(item for item in spec.files if item.path == FILE_NAME)
        self.assertEqual((weight.bytes, weight.sha256), (MODEL_BYTES, MODEL_SHA256))
        notice = next(item for item in spec.files if item.path.startswith("notices/"))
        self.assertEqual((notice.bytes, notice.sha256), (NOTICE, APACHE))
        self.assertEqual(
            [(row.license_id, row.decision, row.licensors, row.record_digest, row.text_sha256)
             for row in spec.licenses],
            [("apache-2.0", "affirmative", ("Alibaba Cloud / Qwen",), self.record.digest, APACHE)],
        )
        generated = generate_qwen35_4b_q4km_records(
            ROOT / "third_party/kilix-license/src/kilix_license/data")
        self.assertEqual(generated[0].digest, self.record.digest)
        self.assertEqual(self.record.digest, "4e659f04e0cd1a2bf1f8b21c75b077a3cd21883f79a0ee54ada0cc9d6ccfc7cd")
        self.assertTrue(standard_policy_eligible(self.record))
        pin = json.loads((ROOT / "tools/upstream-pins" / (MODEL_ID + ".json")).read_bytes())
        self.assertEqual(pin["context"], 32768)
        self.assertEqual(pin["members"], [{
            "bytes": MODEL_BYTES, "path": FILE_NAME, "sha256": MODEL_SHA256, "url": SOURCE,
        }])

    def test_upstream_pin_refuses_a_drifted_record(self):
        AssetSpec.from_mapping(_raw())
        other = SOURCE.replace(FILE_NAME, "other.gguf")
        for label, change in (
            ("url", lambda raw: raw["source"]["fetch"][0].update(url=other)),
            ("version", lambda raw: raw.update(version="0" * 40)),
            ("provider", lambda raw: raw.update(provider="kilix-ollama")),
            ("revision", lambda raw: raw["source"]["provenance"].update(revision="0" * 40)),
            ("sha", lambda raw: next(item for item in raw["files"] if item["path"] == FILE_NAME).update(sha256="0" * 64)),
        ):
            with self.subTest(changed=label):
                raw = copy.deepcopy(_raw())
                change(raw)
                with self.assertRaisesRegex(CatalogError, "upstream"):
                    AssetSpec.from_mapping(raw)

    def test_first_use_shows_apache_and_decline_fetches_nothing(self):
        spec = verified_packaged_catalog().require_asset(MODEL_ID)
        scratch = Path(tempfile.mkdtemp(prefix="kilix-content-qwen35-q4km-"))
        texts = load_determined_texts(scratch / "texts")
        store = FakeStore(scratch / "receipts")
        screen = present_asset(spec, self.record, texts, receipts=store, records=self.records).decode("utf-8")
        for expected in (MODEL_ID, SOURCE, str(MODEL_BYTES), "apache-2.0", "Apache License",
                         "Alibaba Cloud / Qwen"):
            self.assertIn(expected, screen)
        upstream = FakeUpstream()
        self.addCleanup(upstream.close)
        body = b"GGUF-stub"
        url = upstream.add("/" + FILE_NAME, body)
        raw = copy.deepcopy(_raw())
        raw["source"]["fetch"] = [{"path": FILE_NAME, "url": url}]
        raw["source"]["provenance"] = {"original_url": url, "project": "example/files", "revision": "1"}
        raw["id"] = raw["label"] = "fixture-qwen35-q4km"
        raw["version"] = "fixture"
        for item in raw["files"]:
            if item["path"] == FILE_NAME:
                item.update(bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
        installed = sum(item["bytes"] for item in raw["files"])
        raw["sizes"] = {"download_bytes": len(body), "installed_bytes": installed, "temporary_bytes": installed}
        fixture = AssetSpec.from_mapping(raw)
        installer = Installer(str(scratch / "root"))
        declined = install_with_agreement(
            fixture, installer=installer, store=store, records=self.records, texts=texts,
            typed_text=None, screen=io.BytesIO(), decline=True)
        self.assertIsNone(declined)
        self.assertEqual(list(store.root.glob("*.json")), [])
        self.assertEqual(upstream.requests(), [])
        result = install_with_agreement(
            fixture, installer=installer, store=store, records=self.records, texts=texts,
            typed_text="y", screen=io.BytesIO())
        self.assertIsNotNone(result)
        root = Path(result[0])
        self.assertEqual((root / FILE_NAME).read_bytes(), body)
        notice = root / "notices/LICENSE-apache-2.0.txt"
        self.assertEqual(hashlib.sha256(notice.read_bytes()).hexdigest(), APACHE)
        self.assertEqual(len(notice.read_bytes()), NOTICE)
