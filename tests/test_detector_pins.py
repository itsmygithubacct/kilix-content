"""Verify detector selection through the production catalog authority."""
import json
from pathlib import Path
import unittest

from tests.support.historical_catalog import historical_catalog
from kilix_content import verified_packaged_catalog


class DetectorPins(unittest.TestCase):
    def test_puzzllm_uses_its_own_checkout_and_preserves_the_existing_game_sdk(self):
        catalog = verified_packaged_catalog()
        room = catalog.require('puzzllm')
        self.assertEqual(room.install_id, 'puzzllm')
        self.assertEqual(room.repository, 'https://github.com/itsmygithubacct/kilix-games')
        self.assertEqual(room.ref, '5bcd599ce4459fa807294f6117d0b9213fa27e80')
        self.assertEqual((room.kind, room.source_type, room.launch_mode),
                         ('game', 'git', 'terminal'))
        self.assertEqual(room.build, ('make', '-C', 'puzzllm', 'all'))
        self.assertEqual(room.binary, 'puzzllm/bin/puzzllm')
        previous = [entry for entry in catalog
                    if entry.repository == room.repository and entry.content_id != room.content_id]
        self.assertEqual(len(previous), 12)
        self.assertEqual({entry.ref for entry in previous},
                         {'6d08a74fa6e0496a842944151d514d05139eff94'})
        self.assertEqual(len({entry.install_id for entry in previous + [room]}), 13)

    def test_selection_preserves_assets_and_application_behavior(self):
        pins = {
            'kilix-amp': 'a66a010cc55d306d7a95e3bdefd536056e06bbbe',
            'kilix-object-detect': 'aea80723ff7cf667de567d833c306500d78ba735',
            'kilix-nvr': 'fa37a4f7f8863842955b995a08fa1fef819b4611',
            'kilix-rtsp': '23a539888af7f675300ebc17898bccc2b212c0d0',
        }
        catalog = verified_packaged_catalog()
        for name, ref in pins.items():
            self.assertEqual(catalog.require(name).ref, ref)
        root = Path(__file__).resolve().parents[1]
        before = historical_catalog()
        after = json.loads((root / 'src/kilix_content/catalog/plebian.json').read_bytes())
        for document in (before, after):
            document['assets'] = [asset for asset in document['assets']
                                  if asset['id'] not in ('needle2-kilix-panes', 'lfm2-kilix-commands', 'lfm3-kilix-commands', 'paradee-8m-v1.2', 'en-core-web-sm-3.8.0', 'pp-ocrv6-small-det', 'pp-ocrv6-small-rec', 'qwen-0.8b-no-loop-02', 'qwen3.5-4b-q4km',
                                                'faster-whisper-medium-en', 'demucs-htdemucs-6s',
                                                'faster-whisper-large-v3')]
        self.assertEqual(before['assets'], after['assets'])
        for entry in before['content']:
            if entry['id'] in pins:
                entry['source']['ref'] = pins[entry['id']]
                if entry['id'] == 'kilix-nvr':
                    # The recorder checks camera certificates and draws PNGs.
                    entry['dependency_hint'] = entry['dependency_hint'].replace(
                        'sqlite3 and zlib', 'SQLite, OpenSSL, libpng and zlib')
                elif entry['id'] == 'kilix-rtsp':
                    # The viewer reads the camera list the recorder reads,
                    # so it must know the same certificate settings.
                    entry['dependency_hint'] = entry['dependency_hint'].replace(
                        'zlib development files to build and',
                        'OpenSSL and zlib development files to build, and')
            elif entry['id'] == 'kilix-pdf':
                entry['source']['ref'] = '32dde4f57328b3b7c12330246e346e4150c8fee1'
            elif entry['id'] == 'kilix-pdf-conversion':
                entry['source']['ref'] = '06d23487aaa71260f08bee40b619844c9e0b3845'
            elif entry['id'] == 'kilix-help-llm':
                entry['source']['ref'] = '431b228a882756cc1e3a6410b46c8b7dc6e7d09a'
            elif entry['id'] == 'playalong':
                # 2026-11-08: Playalong takes every model from Kilix's
                # licence records and never downloads one itself.
                entry['source']['ref'] = 'a11a02195765f3411249587918864e95dbf1fd9b'
            elif entry['id'] == 'kilix-needle':
                entry['source']['ref'] = 'dd49acc7b7f7887fa67e04127ad2d519dc30d7a5'
                # Owner determination 2026-11-07: LFM2's terms are a notice.
                entry['dependency_hint'] = entry['dependency_hint'].replace(
                    'after licence review and acceptance;',
                    'after showing its licence terms, which are a notice and take no agreement;')
                # Owner decision 2026-11-15: LFM2 is a first-use download and
                # Ask uses its grammar until the model is installed.
                for field, old, new in (
                        ('dependency_hint',
                         '`kilix-needle install --commands` installs the default LFM2 Ask model',
                         'Ask uses its grammar until a model is installed and downloads none on its own; '
                         '`kilix-needle install --commands` installs the LFM2 Ask model'),
                        ('description',
                         'with a pinned local LFM2 model, an optional Needle 3 model and grammar shortcuts.',
                         'with its grammar, and with the pinned local LFM2 model once that is installed, '
                         'or an optional Needle 3 model.')):
                    self.assertEqual(entry[field].count(old), 1, field)
                    entry[field] = entry[field].replace(old, new)
            elif entry['id'] == 'kilix-claudex':
                # RC9 selects Claudex 1f9d3c9: trust prompts are reported,
                # fresh readings skipped, and the dashboard opens in a pane.
                entry['source']['ref'] = '1f9d3c9c5950589182250e5e0b3267b3e65843a4'
        # RC9 selects shared inventory and log adapters from kilix-tui-utils.
        for package in before['packages']:
            if package['id'] == 'kilix-tui-utils':
                package['source']['ref'] = 'b65ee7a46d11a6d4cd53f3bf8aa48c1c6f06bff7'
        # 2026-11-23: the twelve kilix-games entries move from 668faac to
        # 6d08a74 (Chess Bash review, SDK with the run-based convex fill).
        # Only their ref changes.
        games = [entry for entry in before['content']
                 if entry.get('source', {}).get('repository') ==
                 'https://github.com/itsmygithubacct/kilix-games']
        self.assertEqual(len(games), 12)
        for entry in games:
            self.assertEqual(entry['source']['ref'],
                             '668faacf17a84ed74f6fd1c2fa417d19574e3327')
            entry['source']['ref'] = '6d08a74fa6e0496a842944151d514d05139eff94'
        # 2026-11-10: Todo and Scheduled Tasks are added for 0.2.4. They are
        # new entries and change no existing one. Outline passes --cells
        # because tui is another name for gui on these two programs.
        # PuzzLLM is an independent entry. Compare every pre-existing game
        # with its own historical source and behavior below.
        added = ('kilix-todo', 'kilix-scheduled-task', 'puzzllm')
        self.assertEqual([entry['id'] for entry in before['content'] if entry['id'] in added], [])
        self.assertEqual([entry['id'] for entry in after['content'] if entry['id'] in added],
                         list(added))
        after['content'] = [entry for entry in after['content'] if entry['id'] not in added]
        # Help has its own source/action contract and can evolve independently
        # of detector selection. Retain the byte comparison for every other app.
        for document in (before, after):
            document['content'] = [entry for entry in document['content']
                                   if entry['id'] != 'kilix-help-llm']
        self.assertEqual(before, after)
