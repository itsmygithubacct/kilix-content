"""An installation made from a game's retired repository is moved aside.

0.2.4 moved several games into the kilix-games monorepo. A managed checkout
an earlier release made from the old repository must not stop the game from
installing again: a clean one is kept whole at ``<dir>.pre-<release>`` once
the new source has built, while a modified one, an attached one, or one from
an origin nobody published for that id is still refused and left untouched.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from kilix_content import ContentSpec, Installer, InstallError, default_catalog
from kilix_content.install import RETIRED_GIT_ORIGINS


def run(*argv: str, cwd: Path) -> str:
    result = subprocess.run(argv, cwd=cwd, check=True, capture_output=True, text=True)
    return result.stdout.strip()


def make_repo(path: Path, body: str) -> str:
    path.mkdir()
    (path / "game").write_text(f"#!/bin/sh\necho {body}\n")
    os.chmod(path / "game", 0o755)
    (path / "Makefile").write_text("all:\n\ttrue\n")
    run("git", "init", "--quiet", cwd=path)
    run("git", "config", "user.name", "Fixture", cwd=path)
    run("git", "config", "user.email", "fixture@example.invalid", cwd=path)
    run("git", "add", "game", "Makefile", cwd=path)
    run("git", "commit", "--quiet", "-m", body, cwd=path)
    return run("git", "rev-parse", "HEAD", cwd=path)


def spec_for(repository: Path, ref: str, build: list[str] | None = None) -> ContentSpec:
    return ContentSpec.from_mapping(
        {
            "id": "fixture",
            "label": "Fixture",
            "kind": "game",
            "source": {"type": "git", "repository": str(repository), "ref": ref},
            "binary": "game",
            "build": build or [],
        }
    )


class RetiredOriginTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.old = self.root / "old-standalone"
        self.new = self.root / "monorepo"
        self.old_ref = make_repo(self.old, "old")
        self.new_ref = make_repo(self.new, "new")
        self.data = self.root / "data"
        self.env = dict(os.environ, GIT_ALLOW_PROTOCOL="file")
        self.retired = {"fixture": ("0.2.4", (str(self.old),))}
        # The earlier release's installer knew only the old repository.
        Installer(str(self.data), env=self.env, retired_origins={}).ensure(
            spec_for(self.old, self.old_ref)
        )
        self.installed = self.data / "fixture"
        # A player's save beside the binary is untracked and must survive.
        (self.installed / "save.dat").write_text("level 9\n")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def installer(self, retired=None) -> Installer:
        return Installer(
            str(self.data),
            env=self.env,
            retired_origins=self.retired if retired is None else retired,
        )

    def test_clean_checkout_of_a_retired_origin_is_kept_aside(self) -> None:
        messages: list[str] = []
        executable = self.installer().ensure(
            spec_for(self.new, self.new_ref), messages.append
        )
        self.assertEqual(executable, str(self.installed / "game"))
        self.assertEqual(run("git", "config", "remote.origin.url", cwd=self.installed),
                         str(self.new))
        self.assertEqual(run("git", "rev-parse", "HEAD", cwd=self.installed), self.new_ref)
        aside = self.data / "fixture.pre-0.2.4"
        self.assertEqual(run("git", "config", "remote.origin.url", cwd=aside), str(self.old))
        self.assertEqual(run("git", "rev-parse", "HEAD", cwd=aside), self.old_ref)
        self.assertEqual((aside / "save.dat").read_text(), "level 9\n")
        self.assertTrue(any(str(aside) in message for message in messages), messages)
        self.assertEqual(self.installer().ready(spec_for(self.new, self.new_ref)), executable)

    def test_retired_github_clone_url_preserves_the_old_checkout(self) -> None:
        release, origins = RETIRED_GIT_ORIGINS["chess-bash"]
        origin = origins[0] + ".git"
        run("git", "remote", "set-url", "origin", origin, cwd=self.installed)
        installer = self.installer(retired={"fixture": (release, origins)})
        executable = installer.ensure(spec_for(self.new, self.new_ref))
        aside = self.data / "fixture.pre-0.2.4"
        self.assertEqual(run("git", "remote", "get-url", "origin", cwd=aside), origin)
        self.assertEqual((aside / "save.dat").read_text(), "level 9\n")
        self.assertEqual(installer.ready(spec_for(self.new, self.new_ref)), executable)

    def test_clone_suffix_only_applies_to_the_listed_github_game(self) -> None:
        release, origins = RETIRED_GIT_ORIGINS["chess-bash"]
        installer = self.installer(retired={"fixture": (release, origins)})
        for url in (origins[0] + ".git.git", origins[0] + ".git/other",
                    RETIRED_GIT_ORIGINS["joustix"][1][0] + ".git"):
            with self.subTest(url=url):
                run("git", "remote", "set-url", "origin", url, cwd=self.installed)
                self.assertRefusedAndUntouched(installer, "unexpected origin")
        run("git", "remote", "set-url", "origin", str(self.old) + ".git", cwd=self.installed)
        self.assertRefusedAndUntouched(self.installer(), "unexpected origin")

    def test_an_earlier_aside_copy_is_never_overwritten(self) -> None:
        (self.data / "fixture.pre-0.2.4").mkdir()
        (self.data / "fixture.pre-0.2.4" / "keep").write_text("first\n")
        self.installer().ensure(spec_for(self.new, self.new_ref))
        self.assertEqual((self.data / "fixture.pre-0.2.4" / "keep").read_text(), "first\n")
        second = self.data / "fixture.pre-0.2.4.2"
        self.assertEqual(run("git", "rev-parse", "HEAD", cwd=second), self.old_ref)

    def assertRefusedAndUntouched(self, installer: Installer, pattern: str) -> None:
        with self.assertRaisesRegex(InstallError, pattern):
            installer.ensure(spec_for(self.new, self.new_ref))
        self.assertEqual(run("git", "rev-parse", "HEAD", cwd=self.installed), self.old_ref)
        self.assertEqual(sorted(path.name for path in self.data.iterdir()
                                if not path.name.startswith(".")), ["fixture"])

    def test_unknown_origin_is_still_refused(self) -> None:
        self.assertRefusedAndUntouched(self.installer(retired={}), "unexpected origin")
        other = {"fixture": ("0.2.4", (str(self.root / "someone-else"),))}
        self.assertRefusedAndUntouched(self.installer(retired=other), "unexpected origin")
        wrong_id = {"another-game": ("0.2.4", (str(self.old),))}
        self.assertRefusedAndUntouched(self.installer(retired=wrong_id), "unexpected origin")

    def test_modified_checkout_is_refused(self) -> None:
        with (self.installed / "game").open("a") as stream:
            stream.write("# local edit\n")
        self.assertRefusedAndUntouched(self.installer(), "modified managed checkout")

    def test_attached_checkout_is_refused(self) -> None:
        run("git", "switch", "--quiet", "-c", "mine", cwd=self.installed)
        self.assertRefusedAndUntouched(self.installer(), "attached managed checkout")

    def test_failed_build_leaves_the_earlier_installation_in_place(self) -> None:
        with self.assertRaises(InstallError):
            self.installer().ensure(spec_for(self.new, self.new_ref, ["false"]))
        self.assertEqual(run("git", "rev-parse", "HEAD", cwd=self.installed), self.old_ref)
        self.assertFalse((self.data / "fixture.pre-0.2.4").exists())
        self.assertEqual((self.installed / "save.dat").read_text(), "level 9\n")

    def test_release_label_must_be_a_plain_version(self) -> None:
        unsafe = {"fixture": ("../escape", (str(self.old),))}
        self.assertRefusedAndUntouched(self.installer(retired=unsafe), "unexpected origin")


class PackagedRetiredOrigins(unittest.TestCase):
    def test_every_retired_origin_belongs_to_a_moved_catalog_game(self) -> None:
        catalog = default_catalog()
        for content_id, (release, origins) in RETIRED_GIT_ORIGINS.items():
            spec = catalog.require(content_id)
            self.assertEqual(spec.kind, "game")
            self.assertEqual(spec.repository, "https://github.com/itsmygithubacct/kilix-games")
            self.assertEqual(release, "0.2.4")
            self.assertTrue(origins)
            self.assertNotIn(spec.repository, origins)
            for origin in origins:
                self.assertTrue(origin.startswith("https://github.com/itsmygithubacct/"))


if __name__ == "__main__":
    unittest.main()
