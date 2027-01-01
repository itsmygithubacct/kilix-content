"""Verify the published panes model independently of the stock model."""
import copy
import hashlib
import json
from pathlib import Path
import unittest

from kilix_content import verified_packaged_catalog
from kilix_content.model import Catalog, CatalogError
from kilix_license.catalog import load_determined_records

ROOT = Path(__file__).resolve().parents[1]
MODEL = "needle2-kilix-panes"
VERSION = "needle2-kilix-panes-20270101-v9"
REVISION = "d4f214d9f03c5e1822c5e0809913d91f6e7786ce"
ARCHIVE = f"https://github.com/itsmygithubacct/kilix-needle/releases/download/{VERSION}/{VERSION}.tar.gz"


class Needle2PanesTests(unittest.TestCase):
    def test_verified_bundle_matches_the_release_and_both_notices(self):
        pin = json.loads((ROOT / f"tools/upstream-pins/{MODEL}.json").read_bytes())
        spec = verified_packaged_catalog().require_asset(MODEL)
        self.assertEqual((spec.version, spec.root), (VERSION, VERSION))
        self.assertEqual((spec.url, spec.provenance_url), (ARCHIVE, ARCHIVE))
        self.assertEqual(spec.provenance_revision, REVISION)
        self.assertEqual(spec.archive_bytes, 13036065)
        self.assertEqual(spec.archive_sha256, "8401c73f70358a30a865f795b04002f7c4c06ceed00dc245204dbed1c5e2bbb9")
        self.assertEqual(spec.consumer_schema, "kilix.needle2.panes/v1")
        self.assertEqual(spec.provider, "kilix-needle")
        files = {item.path: (item.bytes, item.sha256) for item in spec.files}
        expected = {f["path"]: (f["bytes"], f["sha256"]) for f in pin["members"]}
        self.assertEqual(set(expected), {"tuned.cact", "RELEASE.txt", "gates.json", "SHA256SUMS"})
        self.assertEqual(files["tuned.cact"], (
            13737807, "9a0b735e0eb0a976fb767343ddb0b1f78f0614c58bc318e5f24b961fefbab95f"
        ))
        record = load_determined_records().by_id(MODEL)
        license_row, = spec.licenses
        self.assertEqual(license_row.record_digest, record.digest)
        self.assertEqual(license_row.license_id, "apache-2.0")
        self.assertEqual(license_row.decision, "affirmative")
        statement, = record.statements
        self.assertEqual(statement.id, "modified-model")
        for name, digest in [("LICENSE-apache-2.0", record.text_sha256),
                             ("modified-model", statement.text_sha256)]:
            data = (ROOT / "third_party/kilix-license/src/kilix_license/data/texts" / digest).read_bytes()
            expected[f"notices/{name}.txt"] = (len(data), hashlib.sha256(data).hexdigest())
        self.assertEqual(files, expected)

    def test_owned_archive_permission_is_limited_to_the_published_release(self):
        raw = json.loads((ROOT / "src/kilix_content/catalog/plebian.json").read_bytes())
        for keys, value in [
            (("id",), "another-model"),
            (("provider",), "other-provider"),
            (("version",), MODEL + "-20270102-v10"),
            (("compatibility", "consumer_schema"), "kilix.needle3.model/v1"),
            (("licenses", 0, "id"), "mit"),
            (("source", "provenance", "project"), "itsmygithubacct/kilix"),
            (("source", "provenance", "revision"), "a" * 40),
            (("source", "provenance", "original_url"), ARCHIVE + "?other"),
            (("source", "url"), ARCHIVE + "?other"),
        ]:
            changed = copy.deepcopy(raw)
            target = next(a for a in changed["assets"] if a["id"] == MODEL)
            for key in keys[:-1]:
                target = target[key]
            target[keys[-1]] = value
            with self.subTest(keys=keys), self.assertRaises(CatalogError):
                Catalog.from_mapping(changed)
