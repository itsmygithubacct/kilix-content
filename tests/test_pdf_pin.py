"""Exercise the production trust root when selecting the reviewed PDF, Help and Needle apps."""
import json
from pathlib import Path
import unittest

from tests.support.historical_catalog import historical_catalog
from kilix_content import verified_packaged_catalog

class PDFPinTests(unittest.TestCase):
    def test_reviewed_consumers_and_unchanged_model_assets(self):
        catalog=verified_packaged_catalog()
        self.assertEqual(catalog.require('kilix-pdf-conversion').ref,'06d23487aaa71260f08bee40b619844c9e0b3845')
        self.assertEqual(catalog.require('kilix-help-llm').ref,'431b228a882756cc1e3a6410b46c8b7dc6e7d09a')
        self.assertEqual(catalog.require('kilix-needle').ref,'a6139afde47071f27983bbdf4b2693af99fe6c68')
        root=Path(__file__).resolve().parents[1]
        before = historical_catalog()
        after=json.loads((root/'src/kilix_content/catalog/plebian.json').read_bytes())
        self.assertEqual(len(after['assets']),49)
        for document in (before, after):
            document['assets']=[asset for asset in document['assets']
                                if asset['id'] not in ('basic-pitch-icassp-2022-onnx',
                                                       'paradee-8m-v1.2', 'en-core-web-sm-3.8.0', 'qwen-0.8b-no-loop-02',
                                                       'qwen3.5-4b-q4km',
                                                       'pp-ocrv6-small-det', 'pp-ocrv6-small-rec',
                                                       'faster-whisper-medium-en',
                                                       'demucs-htdemucs-6s',
                                                       'faster-whisper-large-v3',
                                                       'needle2-kilix-panes', 'lfm2-kilix-commands', 'lfm3-kilix-commands')]
        self.assertEqual(before['assets'],after['assets'])
        # Application actions can advance independently of model asset bytes.
        # The selected consumer pins and model assets above remain checked.
