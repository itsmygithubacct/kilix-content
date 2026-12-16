"""Offline selection, authentication, rollback and Git fallback for playable releases."""
from __future__ import annotations

import hashlib
import io
import os
import tarfile
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from kilix_content import InstallError, Installer, verified_packaged_catalog
from kilix_content import game_releases as games
from kilix_content.fetch import DownloadError


def sha(data):
    return hashlib.sha256(data).hexdigest()


class GameReleases(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.system = self.root / "system"
        self.home = self.root / "games"
        self.catalog = verified_packaged_catalog()
        self.spec = self.catalog.require("kilix-billiards")
        self.release = next(x for x in games.RELEASES if
                            x.game == self.spec.content_id and x.renderer == "terminal")
        self.data = {
            self.spec.binary: b"playable fixture",
            "LICENSE": b"source license",
            "NOTICE.txt": b"release terms",
            "assets/scene": b"artwork",
        }
        manifest = "".join(sha(b) + "  " + k + "\n" for k, b in self.data.items()).encode()
        self.data["SHA256SUMS"] = manifest
        self.payload = self.archive()
        self.release = replace(self.release, manifest=sha(manifest),
                               sha256=sha(self.payload), size=len(self.payload))
        self.installer = Installer(str(self.home), env={})
        self.dest = self.home / self.release.name
        for p in (patch.object(games, "SYSTEM", self.system),
                  patch.object(games.source_carrier, "DEFAULT", self.root / "no-carrier"),
                  patch.object(games, "supported", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def archive(self, bad_link=False):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            for name, data in self.data.items():
                f = tarfile.TarInfo(self.release.name + "/" + name)
                f.size = len(data)
                f.mode = 0o755 if name.startswith("bin/") else 0o644
                archive.addfile(f, io.BytesIO(data))
            if bad_link:
                link = tarfile.TarInfo(self.release.name + "/unwanted-link")
                link.type = tarfile.SYMTYPE
                link.linkname = "../outside"
                archive.addfile(link)
        return stream.getvalue()

    def download(self, url, path, *, expected_bytes, expected_sha256, **_):
        self.assertEqual(url, self.release.url)
        self.assertEqual(expected_bytes, len(self.payload))
        self.assertEqual(expected_sha256, sha(self.payload))
        Path(path).write_bytes(self.payload)

    def install(self):
        with patch.object(games, "RELEASES", (self.release,)), \
                patch("kilix_content.install.fetch_exact", side_effect=self.download) as get:
            executable = self.installer.ensure(self.spec)
            self.assertEqual(get.call_count, 1)
            self.assertEqual(executable, str(self.dest / self.spec.binary))
            self.assertEqual(self.installer.ensure(self.spec), executable)
            self.assertEqual(self.installer.ready(self.spec, str(self.dest / "bin")), executable)
            self.assertEqual(self.installer.ready(self.spec, str(self.dest)), executable)
            self.assertEqual(get.call_count, 1)
            return Path(executable)

    def test_releases_are_bound_to_game_checkout_and_platform(self):
        self.assertEqual(len(games.RELEASES), 4)
        for item in games.RELEASES:
            spec = self.catalog.require(item.game)
            self.assertEqual(item, games.select(spec, {"KILIX_GAME_BUILD": item.renderer}))
            self.assertEqual(item.revision, spec.ref)
            self.assertRegex(item.sha256, r"^[0-9a-f]{64}$")
            self.assertRegex(item.manifest, r"^[0-9a-f]{64}$")
            self.assertTrue(item.url.startswith(spec.repository + "/releases/download/v"))
            for change in (dict(ref="0"*40), dict(binary="other"), dict(build=()),
                           dict(kind="app"), dict(repository="https://example.org/other"),
                           dict(source_type="archive"), dict(package_id="other")):
                self.assertIsNone(games.select(replace(spec, **change), {}))
        with patch.object(games, "supported", return_value=False):
            self.assertIsNone(games.select(self.spec, {}))
        with patch.object(games, "graphics", return_value=True):
            self.assertEqual(games.select(self.spec, {"WAYLAND_DISPLAY": "test"}).renderer, "wayland")
        with patch.object(games, "graphics", return_value=False):
            self.assertEqual(games.select(self.spec, {"WAYLAND_DISPLAY": "test"}).renderer, "terminal")

    def test_preserves_existing_source_install_and_saves(self):
        git = self.home / self.spec.content_id
        git.mkdir()
        (git / "save").write_bytes(b"save data")
        self.install()
        self.assertEqual((git / "save").read_bytes(), b"save data")
        with patch.object(games, "RELEASES", (self.release,)):
            self.installer.env["KILIX_GAME_BUILD"] = "source"
            self.assertIsNone(self.installer.ready(self.spec, str(self.dest)))
            self.assertIsNone(self.installer.ready(self.spec, str(self.dest / "bin")))
            self.installer.env.clear()
            with patch.object(games, "RELEASES", ()):
                self.assertIsNone(self.installer.ready(self.spec, str(self.dest)))

    def test_verified_os_game_works_with_a_source_carrier_and_without_network(self):
        self.installer.env["KILIX_SOURCE_CARRIER_MANIFEST"] = "/offline/source.json"
        self.assertIsNone(games.select(self.spec, self.installer.env))
        self.installer.env.clear()
        self.install()
        self.system.mkdir()
        system = self.system / self.release.name
        self.dest.rename(system)
        self.installer.env["KILIX_SOURCE_CARRIER_MANIFEST"] = "/offline/source.json"
        with patch.object(games, "RELEASES", (self.release,)), \
                patch("kilix_content.install.fetch_exact", side_effect=AssertionError):
            self.assertEqual(self.installer.ensure(self.spec), str(system / self.spec.binary))
            with patch.dict(os.environ, self.installer.env, clear=True):
                self.assertEqual(Installer.system_game(self.spec), str(system / self.spec.binary))
                (system / "NOTICE.txt").unlink()
                self.assertIsNone(Installer.system_game(self.spec))
                with self.assertRaises(InstallError):
                    self.installer.ensure(self.spec)
            self.assertFalse(self.dest.exists())

    def test_installed_terminal_release_works_offline_on_wayland(self):
        exe = self.install()
        self.installer.env["WAYLAND_DISPLAY"] = "wayland-0"
        native = replace(self.release, renderer="wayland")
        with patch.object(games, "RELEASES", (self.release, native)), \
                patch.object(games, "graphics", return_value=True), \
                patch("kilix_content.install.fetch_exact", side_effect=AssertionError):
            self.assertEqual(self.installer.ensure(self.spec), str(exe))
            self.installer.env["KILIX_GAME_BUILD"] = "wayland"
            self.assertIsNone(self.installer.ready(self.spec))

    def test_corrupt_download_and_mismatched_manifest_are_never_selected(self):
        with patch.object(games, "RELEASES", (self.release,)):
            with patch("kilix_content.install.fetch_exact", side_effect=DownloadError("digest-mismatch")):
                with self.assertRaises(InstallError):
                    self.installer.ensure(self.spec)
            for data in (self.archive(bad_link=True), self.payload[:16]):
                with patch("kilix_content.install.fetch_exact",
                           side_effect=lambda _, name, **kw: Path(name).write_bytes(data)):
                    with self.assertRaises(InstallError):
                        self.installer.ensure(self.spec)
            self.data["assets/scene"] = b"changed"
            with patch("kilix_content.install.fetch_exact",
                       side_effect=lambda _, name, **kw: Path(name).write_bytes(self.archive())):
                with self.assertRaises(InstallError):
                    self.installer.ensure(self.spec)
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.home.glob(".*.install-*")))

    def test_tampered_install_is_not_overwritten_or_run(self):
        exe = self.install()
        release = self.release
        with patch.object(games, "RELEASES", (release,)):
            for name in self.data:
                file = self.dest / name
                original = file.read_bytes()
                file.write_bytes(b"changed")
                self.assertIsNone(self.installer.ready(self.spec))
                with self.assertRaises(InstallError):
                    self.installer.ensure(self.spec)
                self.assertEqual(file.read_bytes(), b"changed")
                file.write_bytes(original)
            self.assertEqual(self.installer.ready(self.spec), str(exe))
            exe.chmod(0o600)
            self.assertIsNone(self.installer.ready(self.spec))
            exe.chmod(0o755)
            (self.dest / "unexpected").write_text("extra")
            self.assertIsNone(self.installer.ready(self.spec))
            (self.dest / "unexpected").unlink()
            folder = self.dest / "assets"
            folder.rename(self.root / "original")
            folder.symlink_to(self.root / "original")
            self.assertIsNone(self.installer.ready(self.spec))
            folder.unlink()
            (self.root / "original").rename(folder)
            exe.rename(self.root / "copy")
            os.mkfifo(exe)
            self.assertIsNone(self.installer.ready(self.spec))



class GamePlatforms(unittest.TestCase):
    def test_minimum_libc_and_architecture(self):
        with patch.object(games.sys, "platform", "linux"), \
                patch.object(games.platform, "machine", return_value="x86_64"):
            for value, works in (("glibc 2.38", True), ("glibc 2.39", True),
                                 ("glibc 2.37", False), ("musl", False), (None, False)):
                with patch.object(games.os, "confstr", return_value=value, create=True):
                    self.assertEqual(games.supported(), works)
            with patch.object(games.platform, "machine", return_value="aarch64"):
                self.assertFalse(games.supported())
