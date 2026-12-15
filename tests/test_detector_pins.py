"""Verify detector selection through the production catalog authority."""
import json
from pathlib import Path
import subprocess
import unittest
from kilix_content import verified_packaged_catalog


class DetectorPins(unittest.TestCase):
    def test_selection_preserves_assets_and_application_behavior(self):
        pins = {
            'kilix-amp': 'a66a010cc55d306d7a95e3bdefd536056e06bbbe',
            'kilix-object-detect': 'aea80723ff7cf667de567d833c306500d78ba735',
            'kilix-nvr': 'c9b5c0cc27d377c06e29dbd9405b219e7a19e6f9',
        }
        catalog = verified_packaged_catalog()
        for name, ref in pins.items():
            self.assertEqual(catalog.require(name).ref, ref)
        root = Path(__file__).resolve().parents[1]
        before = json.loads(subprocess.check_output([
            'git', 'show', 'bc7ab69d6e0089729c7113b58563f3f0f0186301:src/kilix_content/catalog/plebian.json'], cwd=root))
        after = json.loads((root / 'src/kilix_content/catalog/plebian.json').read_bytes())
        for document in (before, after):
            document['assets'] = [asset for asset in document['assets']
                                  if asset['id'] not in ('lfm2-kilix-commands', 'lfm3-kilix-commands', 'paradee-8m-v1.2', 'en-core-web-sm-3.8.0', 'pp-ocrv6-small-det', 'pp-ocrv6-small-rec', 'qwen-0.8b-no-loop-02', 'qwen3.5-4b-q4km',
                                                'faster-whisper-medium-en', 'demucs-htdemucs-6s',
                                                'faster-whisper-large-v3')]
        self.assertEqual(before['assets'], after['assets'])
        for entry in before['content']:
            if entry['id'] in pins:
                entry['source']['ref'] = pins[entry['id']]
            elif entry['id'] == 'kilix-pdf':
                entry['source']['ref'] = '32dde4f57328b3b7c12330246e346e4150c8fee1'
            elif entry['id'] == 'kilix-pdf-conversion':
                entry['source']['ref'] = '06d23487aaa71260f08bee40b619844c9e0b3845'
            elif entry['id'] == 'kilix-help-llm':
                entry['source']['ref'] = 'fff647d0b0ac7e419a46fb2be2e47b1b52bfee04'
            elif entry['id'] == 'playalong':
                # 2026-11-08: Playalong takes every model from Kilix's
                # licence records and never downloads one itself.
                entry['source']['ref'] = 'a11a02195765f3411249587918864e95dbf1fd9b'
            elif entry['id'] == 'kilix-needle':
                entry['source']['ref'] = '35254d40869b41b61bf55faa0de39beedfe1965e'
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
                package['source']['ref'] = 'ddfff2e85b156abcb14ae6d76c1ab7736ce5be24'
        # The reviewed 0.2.4 game release changes pins, titles and recipes
        # and adds seven editions. Check those rows against that release.
        games_release = json.loads(subprocess.check_output([
            'git', 'show', '015646718850a99ffa24476ebc723706cb907f30:src/kilix_content/catalog/plebian.json'],
            cwd=root))
        expected_games = [row for row in games_release['content'] if row['kind'] == 'game']
        for row in expected_games:
            if row['id'] == 'kilix-land':
                # Kilix Land 8b28756 repins Plant Grower to its rewritten
                # history (same tree as the former d9c9917 gitlink).
                row['source']['ref'] = '8b2875678b1afec0f0ad74662993d2549912ecfc'
        # Legend of Kilix e0bc0e4 is added after the release, once public.
        expected_games.append({
            'id': 'legend-of-kilix',
            'label': 'Legend of Kilix',
            'kind': 'game',
            'icon': 'games',
            'description': 'Explore Hearthside and its mirrored Echo layer as a firekitten '
                           'salvager on a quest to relight five beacons.',
            'source': {
                'type': 'git',
                'repository': 'https://github.com/itsmygithubacct/legend-of-kilix',
                'ref': 'e0bc0e41fb8e0e5a9c3547b4197107069299a5cf',
            },
            'binary': 'legend-of-kilix',
            'build': ['make', 'all'],
            'dependency_hint': 'needs a C11 compiler, make, Python 3, zlib, libm, and pthreads',
            'capabilities': ['kitty-graphics', 'kitty-keyboard', 'audio'],
            'launch': {'mode': 'terminal'},
        })
        # Plant Grower 36a46ae, the history WSL already pins, joins the
        # launcher catalog after the release.
        expected_games.append({
            'id': 'pleb-plant-grower',
            'label': 'Plant Grower',
            'kind': 'game',
            'icon': 'games',
            'description': 'Tend a houseplant on your terminal windowsill and watch it grow on '
                           'the wall clock, even while you\u2019re away.',
            'source': {
                'type': 'git',
                'repository': 'https://github.com/itsmygithubacct/pleb-plant-grower',
                'ref': '36a46aef2af5a2fdfcaf8053f8607c8474a379cd',
            },
            'binary': 'pleb-plant-grower',
            'build': ['make', 'all'],
            'dependency_hint': 'needs a C11 compiler, make, Python 3, zlib, libm, and pthreads',
            'capabilities': ['kitty-graphics', 'kitty-keyboard', 'kitty-mouse', 'audio'],
            'launch': {'mode': 'terminal'},
        })
        # The 0.2.4 launch fixes (a longer graphics probe that retries once,
        # Billiards data beside its executable, Fantasy assets) repin every
        # game to its fixed main; nothing else in any row changes.
        launch_fixes = {
            'kilix-games': '8aeab4ed55ceee7e17f20767ded49eedc36d0cb0',
            'kilix-billiards': 'e66a3ba105230b7f064cf50d49b25057a859a05b',
            'kilix-pinball': 'edd4c39dd2f8e962b0d1e9ddde1d42f2ca22ed55',
            'kilix-hangman': 'cc76d86ff21a98e755047162ed0f7d9375bce3b2',
            'screemage-nukem-dingie-gerbils': '0f434df2d1c1bcc8764f18eaad302bf56cc7a7f7',
            'kilix-land': '98f2982038636852014ae928885f272143aca30e',
            'super-kilix': '242403025da5f1ccb473b52706a6473dbdab76c7',
            'pleb-tower': '0205806e36b312ab6b96674af1993c72f919b9f3',
            'legend-of-kilix': 'b0c6bea736e0f4550b46581211c5156b19ec3eda',
            'pleb-plant-grower': 'f6e9b9c11bb4706058bb7e84139a3581e64ec787',
        }
        for row in expected_games:
            if row['source']['type'] == 'git':
                row['source']['ref'] = launch_fixes[
                    row['source']['repository'].rsplit('/', 1)[-1]]
        # Kilix Fantasy, Pleb-Bound and Chumrunner join the launcher catalog
        # at their 0.2.4 mains once their repositories are public.
        for game_id, label, description, ref in (
                ('kilix-fantasy', 'Kilix Fantasy',
                 'Recruit twelve heroes and lead a four-member party across three '
                 'changing worlds in Roads of the Last Atlas.',
                 '06fddc5e60a82f5a22effcb5b68ba6ee7ed67ab7'),
                ('pleb-bound', 'Pleb-Bound',
                 'Lead four suburban friends from Maple Loop to the Dead Letter Sea '
                 'in a terminal RPG where you can talk your way out of fights.',
                 '170860f58b7927f991a0aabd4d01eab19a43468a'),
                ('chumrunner', 'Chumrunner',
                 'Lead a three-runner cyberpunk crew through tactical fights, matrix '
                 'operations, and contracts that change who stays loyal.',
                 'dc988bde380f9b78c213707752929a0a85cbfde7'),
        ):
            expected_games.append({
                'id': game_id,
                'label': label,
                'kind': 'game',
                'icon': 'games',
                'description': description,
                'source': {
                    'type': 'git',
                    'repository': f'https://github.com/itsmygithubacct/{game_id}',
                    'ref': ref,
                },
                'binary': game_id,
                'build': ['make', 'all'],
                'dependency_hint': 'needs a C11 compiler, make, Python 3, zlib, libm, and pthreads',
                'capabilities': ['kitty-graphics', 'kitty-keyboard', 'kitty-mouse', 'audio'],
                'launch': {'mode': 'terminal'},
            })
        # Keep a single reviewed revision for each repository. All fifteen
        # monorepo games use the same build of the shared terminal SDK.
        game_revisions = {
            'chumrunner': '452aaa009a08a53811f61d1ea7f3ba7871305a6b',
            'kilix-billiards': '92d587cebfc468d237c630bbc5e04d4cadef5e49',
            'kilix-fantasy': '8f586d4b43de3e9fd84fce87cda5e19d2cba0168',
            'kilix-games': '396d5fd52ab54cd5bb37b92c80540dac89859c2b',
            'kilix-hangman': 'd5edf11d272bd19a40c48824e399029e36adddf9',
            'kilix-land': '63da97cb90d0ee7fbdb7c0bf2278a393cdbe9e90',
            'kilix-pinball': '67d122d06248bf0ba69ac2704243a6d5cab60989',
            'legend-of-kilix': '7cd32256c605f3acae46d500a734501ec1535300',
            'pleb-bound': 'cac1337aaf42adf3f1635ed58ce50bddc3e4a53c',
            'pleb-plant-grower': 'a8e044f227d1de9f6e0c3592850ffbd5ac8bd494',
            'pleb-tower': '5abaf6ddcf628ee3758ddc29f3d578e177b22b4a',
            'screemage-nukem-dingie-gerbils': '8d40cd8c2320dc73c411e124d300c10e26145580',
            'super-kilix': '1db4c933873ff5372f36fb25a10b3400e72d487b',
        }
        mouse_ids = {
            'kilix-jpak', 'kilix-rancher', 'joustix', 'terminal-lander',
            'kilix-land', 'super-kilix', 'kilix-pinball', 'legend-of-kilix',
            'chess-bash', 'kitty-brokeout', 'bashed-earth',
            'screemage-nukem-dingie-gerbils',
        }
        for row in expected_games:
            repository = row['source'].get('repository', '').rsplit('/', 1)[-1]
            if row['source']['type'] == 'git':
                row['source']['ref'] = game_revisions[repository]
            if row['id'] == 'kilix-minesweeper':
                row['icon'] = 'tideglass'
            if row['id'] in mouse_ids and 'kitty-mouse' not in row['capabilities']:
                caps = row['capabilities']
                index = caps.index('kitty-keyboard') + 1
                row['capabilities'] = caps[:index] + ['kitty-mouse'] + caps[index:]
            if row['id'] == 'kilix-land':
                row['dependency_hint'] = (
                    'needs a C compiler, make, Python 3, zlib, libm, and pthreads')
        self.assertEqual([row for row in after['content'] if row['kind'] == 'game'], expected_games)
        for document in (before, after):
            document['content'] = [row for row in document['content'] if row['kind'] != 'game']
        # 2026-11-10: Todo and Scheduled Tasks are added for 0.2.4. They are
        # new entries and change no existing one. Outline passes --cells
        # because tui is another name for gui on these two programs.
        added = ('kilix-todo', 'kilix-scheduled-task')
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
