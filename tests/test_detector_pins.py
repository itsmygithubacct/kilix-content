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
        # The 0.2.4 games release gate found that quitting under inline frames
        # could leave the terminal in keyboard and mouse modes. Every game on
        # kitty-terminal-session da95029 moves to a main that pins the game SDK
        # with 662d034; nothing else in any row changes.
        quiesce_fixes = {
            'kilix-games': '1ce5cb578d6e24eb79e77dbc24be1b263a7bcfc4',
            'pleb-tower': 'b1d043ff653cf24255ee93e33a3212feef11f678',
            'super-kilix': '638a8cb53e3951132d761a492ef2c30f3d666ade',
            'kilix-land': '75e4bde96ad586d598e1520ce7a738f5efc3ba88',
            'kilix-billiards': 'f1dbfb6d9f196ff45b6b161eef21c1d9cac17791',
            'kilix-pinball': '16a08a9e9c7dadb694e755af0a8ab5af51479a07',
            'kilix-hangman': 'd1cde080633b08b14485d45dd92ab392bb7d6046',
            'screemage-nukem-dingie-gerbils': '7689b9200674bbaec264c7782e9e5e8aeec33b21',
            'pleb-plant-grower': '6e0b77ef24a9b6a4247a9c678613a9b661222864',
            'pleb-bound': 'a10254c69c4c12c427f6093b45db0d6f212a862b',
            'chumrunner': 'c10c4d457c36dba2cf07b723f954fe6d093927f5',
        }
        for row in expected_games:
            repository = row['source'].get('repository', '').rsplit('/', 1)[-1]
            if row['source']['type'] == 'git' and repository in quiesce_fixes:
                row['source']['ref'] = quiesce_fixes[repository]
        # Play-testing found Kilix Solitaire freezing on New Game and Continue
        # at window widths that are not a multiple of 32: the kilix-games ids
        # move to the main with the fix; nothing else in any row changes.
        for row in expected_games:
            if row['source'].get('repository', '').endswith('/kilix-games'):
                row['source']['ref'] = '3b0714648fb421957754e9ec7c181586912198e0'
        # The 0.2.4 TODO passes move nine standalone games to their new
        # mains. Kilix Land's build runs Python 3, and the games whose
        # mouse input was checked gain kitty-mouse.
        todo_mains = {
            'kilix-billiards': 'c65a6ef4ee6ccdfc03e96cfbbf39f8be4bb97357',
            'kilix-pinball': 'e27eb9baca0f3795ece1b099b71763608dfe8230',
            'kilix-land': '18736fc3cb4c3f7b71af49ad3d92461d0369b7c2',
            'super-kilix': 'a1f3b669a8571837637281f257a60b77dbab577b',
            'pleb-tower': '2e35305788ab31b3d3f44c989479befb0f4d6158',
            'legend-of-kilix': '62308621db94a85b4e7ffdfdea11194dc4a28eca',
            'pleb-plant-grower': '86661974bac1e6dfe71e83a83c3d8b89f0a69f99',
            'pleb-bound': '9cfdbbfbbd46e90918c3619f59667aa9f7801d3e',
            'chumrunner': '9f28d69295c209b2d1069612b88c76d814b6c8c1',
        }
        mouse_ids = {
            'kilix-jpak', 'kilix-rancher', 'joustix', 'terminal-lander',
            'kilix-land', 'super-kilix', 'kilix-pinball', 'legend-of-kilix',
            'chess-bash', 'kitty-brokeout', 'bashed-earth',
        }
        for row in expected_games:
            repository = row['source'].get('repository', '').rsplit('/', 1)[-1]
            if row['source']['type'] == 'git' and repository in todo_mains:
                row['source']['ref'] = todo_mains[repository]
            if row['id'] in mouse_ids and 'kitty-mouse' not in row['capabilities']:
                caps = row['capabilities']
                index = caps.index('kitty-keyboard') + 1
                row['capabilities'] = caps[:index] + ['kitty-mouse'] + caps[index:]
            if row['id'] == 'kilix-land':
                row['dependency_hint'] = (
                    'needs a C compiler, make, Python 3, zlib, libm, and pthreads')
        # Kilix Fantasy was still on the session that restores input before
        # the frame has finished. Its catalog row moves to the main that
        # quiesces the framebuffer first; nothing else in the row changes.
        for row in expected_games:
            if row['source'].get('repository', '').endswith('/kilix-fantasy'):
                row['source']['ref'] = '079cf534a3d1628db316efbeaa98c74db83ed95e'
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
