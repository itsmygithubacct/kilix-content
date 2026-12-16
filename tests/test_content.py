from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import re
import shlex
import signal
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
import sys

sys.path.insert(0, str(ROOT / "src"))

import kilix_content
from kilix_content import (
    ActionSpec,
    Catalog,
    CatalogError,
    ContentSpec,
    Installer,
    InstallError,
    LifecycleSpec,
    PackageSpec,
    default_catalog,
    download,
    safe_extract_tar,
    safe_extract_zip,
    verify_git_checkout,
)
from kilix_content.install import (
    ExchangeUnavailable,
    _rename_exchange,
    _run_with_tail,
    set_aside,
)


def _host_can_exchange() -> bool:
    """Whether rename(2) exchange works here (Linux renameat2; not FreeBSD)."""
    with tempfile.TemporaryDirectory() as temporary:
        first, second = os.path.join(temporary, "a"), os.path.join(temporary, "b")
        os.mkdir(first)
        os.mkdir(second)
        try:
            _rename_exchange(first, second)
        except OSError:
            return False
        return True


HOST_CAN_EXCHANGE = _host_can_exchange()
NEEDS_EXCHANGE = unittest.skipUnless(
    HOST_CAN_EXCHANGE,
    "replacing an installed tree needs RENAME_EXCHANGE; NoExchangeHostTests covers this host")


def run(*argv: str, cwd: Path) -> str:
    result = subprocess.run(argv, cwd=cwd, check=True, capture_output=True, text=True)
    return result.stdout.strip()


class ContentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_packaged_catalog_is_valid_and_immutable(self) -> None:
        catalog = default_catalog()
        self.assertIs(catalog, default_catalog())
        self.assertGreaterEqual(len(catalog), 12)
        self.assertEqual(catalog.require("kilix-jpak").launch_mode, "terminal")
        rancher = catalog.require("kilix-rancher")
        self.assertEqual(rancher.binary, "kilix-rancher/kilix-rancher")
        self.assertEqual(rancher.build, ("make", "-C", "kilix-rancher", "all"))
        self.assertEqual(rancher.repository,
                         "https://github.com/itsmygithubacct/kilix-games")
        self.assertEqual(catalog.require("kilix-pong").icon, "pong")
        lights = catalog.require("kilix-lights")
        self.assertEqual(lights.binary, "kilix-lights/bin/kilix-lights")
        self.assertIn("kitty-mouse", lights.capabilities)
        self.assertEqual(catalog.require("kilix-amp").launch_mode, "xpane")
        pdf_viewer = catalog.require("kilix-pdf")
        self.assertEqual(pdf_viewer.binary, "kilix-pdf-viewer")
        self.assertEqual(pdf_viewer.build, ("make", "all"))
        self.assertEqual(pdf_viewer.launch_mode, "terminal")
        self.assertEqual(pdf_viewer.preferred_size, "960x700")
        self.assertIn("application/pdf", pdf_viewer.accepts)
        self.assertTrue(pdf_viewer.require_action("open").accepts_input)
        pdf_conversion = catalog.require("kilix-pdf-conversion")
        self.assertEqual(pdf_conversion.binary, "kilix-pdf")
        self.assertEqual(pdf_conversion.build, ("make", "runtime"))
        self.assertEqual(pdf_conversion.launch_mode, "terminal")
        self.assertEqual(pdf_conversion.preferred_size, "760x520")
        self.assertIn("uv", pdf_conversion.dependency_hint)
        files = catalog.require("kilix-file")
        system = catalog.require("kilix-system-center")
        self.assertEqual(files.install_id, "kilix-tui-utils")
        self.assertEqual(system.install_id, "kilix-tui-utils")
        # The Music playback wave (OD-BN). tests/test_consumer_selection.py
        # says why this value moved and what a re-pin does if it does not.
        self.assertEqual(
            files.ref, "ddfff2e85b156abcb14ae6d76c1ab7736ce5be24"
        )
        self.assertEqual(files.require_action("open").argv, ("--open",))
        self.assertIn("application/pdf", pdf_conversion.accepts)
        self.assertTrue(catalog.require("kilix-session-center").lifecycle.degrades_inplace)
        self.assertEqual(catalog.require("kilix-model-store").command,
                         ("kilix", "bonsai"))
        land = catalog.require("kilix-land")
        self.assertEqual(land.binary, "kilix-land")
        self.assertEqual(land.build, ("make", "all"))
        self.assertEqual(land.kind, "game")
        self.assertIn("kitty-graphics", land.capabilities)
        tmux_manager = catalog.require("kilix-tmux-manager")
        self.assertEqual(tmux_manager.command, ("kilix", "tmux"))
        self.assertEqual(tmux_manager.source_type, "system")
        self.assertTrue(tmux_manager.lifecycle.single_instance)
        self.assertEqual(tmux_manager.lifecycle.startup_timeout_seconds, 30)
        self.assertEqual(tmux_manager.preferred_size, "900x620")
        for entry in catalog:
            if entry.source_type == "git":
                self.assertEqual(len(entry.ref), 40)
            if entry.build[:1] == ("make",):
                # Every make-built entry is `make <target>` and nothing else,
                # with exactly one declared exception: Amp carries ENCODEC=1
                # (OD-BN). Spelling the exception out rather than admitting any
                # trailing argument keeps this a whitelist -- a flag added to
                # some other entry still fails here.
                if entry.content_id == "kilix-amp":
                    expected_build = ("make", "all", "runtime-check", "ENCODEC=1")
                elif (
                    entry.content_id == "kilix-pdf-conversion"
                    or entry.install_id == "kilix-tui-utils"
                ):
                    expected_build = ("make", "runtime")
                elif entry.content_id == "playalong":
                    expected_build = ("make", "setup")
                else:
                    expected_build = ("make", "all")
                if entry.repository == "https://github.com/itsmygithubacct/kilix-games":
                    # Monorepo games build in their own directory, and must
                    # launch the binary from that same directory.
                    game_dir = entry.binary.split("/", 1)[0]
                    expected_build = ("make", "-C", game_dir) + expected_build[1:]
                self.assertEqual(entry.build, expected_build)
        with self.assertRaises(TypeError):
            catalog._by_id["replacement"] = catalog.require("kilix-jpak")

    def test_staged_entries_merge_into_the_packaged_catalog(self) -> None:
        """Finished entries staged until their pinned builds are public.

        Every entry in the packaged catalog is installable exactly as
        written, so an entry whose build only works at a commit that has
        not reached its public repository yet cannot ship there. Each
        fixture below is the exact object destined for the packaged
        catalog's content array, with its ref pinned to the entry
        repository's current public commit. Promotion advances that pin
        to the public commit that carries the entry's build and moves
        the object into plebian.json unchanged.
        """
        staged_dir = Path(__file__).resolve().parent / "staged"
        staged = {
            path.stem: json.loads(path.read_text(encoding="utf-8"))
            for path in sorted(staged_dir.glob("*.json"))
        }
        self.assertEqual(sorted(staged), ["dosbox-kilix", "tmux-browse"])
        shipped = default_catalog()
        for content_id, entry in staged.items():
            self.assertEqual(entry["id"], content_id)
            self.assertIsNone(shipped.get(content_id))
        packaged = json.loads(
            (ROOT / "src/kilix_content/catalog/plebian.json").read_text(
                encoding="utf-8"
            )
        )
        merged = Catalog.from_mapping(
            {**packaged, "content": packaged["content"] + list(staged.values())}
        )
        self.assertEqual(len(merged), len(shipped) + len(staged))
        dosbox = merged.require("dosbox-kilix")
        self.assertEqual(
            dosbox.repository, "https://github.com/itsmygithubacct/dosbox-kilix"
        )
        self.assertEqual(len(dosbox.ref), 40)
        self.assertEqual(dosbox.binary, "src/dosbox-x")
        self.assertEqual(dosbox.build, ("make", "-j8", "all"))
        self.assertEqual(dosbox.kind, "app")
        self.assertEqual(dosbox.launch_mode, "terminal")
        self.assertIn("kitty-graphics", dosbox.capabilities)
        browse = merged.require("tmux-browse")
        self.assertEqual(
            browse.repository, "https://github.com/itsmygithubacct/tmux-browse"
        )
        self.assertEqual(len(browse.ref), 40)
        self.assertEqual(browse.binary, "bin/serve_local.sh")
        self.assertEqual(
            browse.build, ("git", "submodule", "update", "--init", "tmux-cli")
        )
        self.assertEqual(browse.kind, "app")
        self.assertEqual(browse.launch_mode, "terminal")
        self.assertTrue(browse.lifecycle.single_instance)
        self.assertIn("session-read", browse.capabilities)

    def test_runtime_and_package_versions_match(self) -> None:
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        declared = re.search(r'^version = "([^"]+)"$', pyproject, re.MULTILINE)
        self.assertIsNotNone(declared)
        self.assertEqual(kilix_content.__version__, declared.group(1))

    def test_catalog_rejects_mutable_refs_paths_and_duplicates(self) -> None:
        base = {
            "id": "fixture",
            "label": "Fixture",
            "source": {"type": "git", "repository": "fixture", "ref": "a" * 40},
            "binary": "fixture",
        }
        with self.assertRaises(CatalogError):
            ContentSpec.from_mapping(
                {**base, "source": {**base["source"], "ref": "main"}}
            )
        with self.assertRaises(CatalogError):
            ContentSpec.from_mapping({**base, "binary": "../fixture"})
        spec = ContentSpec.from_mapping(base)
        with self.assertRaises(CatalogError):
            Catalog((spec, spec))

    def test_catalog_rejects_unknown_fields_and_wrong_scalar_types(self) -> None:
        base = {
            "id": "fixture",
            "label": "Fixture",
            "source": {"type": "git", "repository": "fixture", "ref": "a" * 40},
            "binary": "fixture",
        }
        invalid_entries = (
            7,
            {**base, "unknown": "value"},
            {**base, "source": {**base["source"], "unknown": "value"}},
            {**base, "launch": {"unknown": "value"}},
            {**base, "source": {"type": []}},
            {**base, "launch": {"mode": []}},
            {**base, "binary": 0},
            {**base, "binary": "bad\x00path"},
            {**base, "launch": {"preferred_size": "wide"}},
        )
        for entry in invalid_entries:
            with self.subTest(entry=entry), self.assertRaises(CatalogError):
                ContentSpec.from_mapping(entry)
        invalid_catalogs = (
            {"schema_version": True, "content": []},
            {"schema_version": 1, "content": [], "unknown": "value"},
            {"schema_version": 1, "content": [7]},
        )
        for catalog in invalid_catalogs:
            with self.subTest(catalog=catalog), self.assertRaises(CatalogError):
                Catalog.from_mapping(catalog)

    def test_catalog_loader_rejects_duplicate_keys_and_oversize_input(self) -> None:
        duplicate = self.root / "duplicate.json"
        duplicate.write_text(
            '{"schema_version":1,"schema_version":1,"content":[]}', encoding="utf-8"
        )
        with self.assertRaisesRegex(CatalogError, "duplicate"):
            Catalog.load(duplicate)
        oversized = self.root / "oversized.json"
        oversized.write_text(" " * (1024 * 1024 + 1), encoding="utf-8")
        with self.assertRaisesRegex(CatalogError, "size limit"):
            Catalog.load(oversized)

    def test_schema_two_packages_flatten_into_shared_content_specs(self) -> None:
        source, _ref = self._git_fixture()
        second = source / "second"
        second.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        second.chmod(0o755)
        run("git", "add", "second", cwd=source)
        run("git", "commit", "--quiet", "-m", "provide second", cwd=source)
        ref = run("git", "rev-parse", "HEAD", cwd=source)
        catalog = Catalog.from_mapping(
            {
                "schema_version": 2,
                "packages": [
                    {
                        "id": "fixture-suite",
                        "source": {
                            "type": "git",
                            "repository": str(source),
                            "ref": ref,
                        },
                        "build": [
                            sys.executable,
                            "-c",
                            "print('built shared fixture package')",
                        ],
                        "dependency_hint": "needs the fixture runtime",
                    }
                ],
                "content": [
                    {
                        "id": "fixture-first",
                        "label": "Fixture First",
                        "kind": "app",
                        "package": "fixture-suite",
                        "binary": "fixture",
                    },
                    {
                        "id": "fixture-second",
                        "label": "Fixture Second",
                        "kind": "app",
                        "package": "fixture-suite",
                        "binary": "second",
                    },
                ],
            }
        )

        first = catalog.require("fixture-first")
        sibling = catalog.require("fixture-second")
        package = catalog.require_package("fixture-suite")
        self.assertEqual(catalog.packages, (package,))
        self.assertEqual(first.package_id, "fixture-suite")
        self.assertEqual(first.install_id, "fixture-suite")
        self.assertEqual(first.repository, str(source))
        self.assertEqual(first.ref, ref)
        self.assertEqual(first.build, package.build)
        self.assertEqual(first.dependency_hint, "needs the fixture runtime")
        self.assertTrue(package.supplies(first))
        self.assertEqual(
            catalog.provided_by("fixture-suite"), (first, sibling)
        )

        data = self.root / "shared-data"
        installer = Installer(
            str(data), env=dict(os.environ, GIT_ALLOW_PROTOCOL="file")
        )
        first_executable = installer.ensure(first)
        with mock.patch.object(
            installer,
            "_ensure_git",
            side_effect=AssertionError("shared package was installed twice"),
        ):
            sibling_executable = installer.ensure(sibling)
        self.assertEqual(first_executable, str(data / "fixture-suite/fixture"))
        self.assertEqual(sibling_executable, str(data / "fixture-suite/second"))
        self.assertEqual(installer.destination(first), installer.destination(sibling))
        with mock.patch(
            "kilix_content.install.verify_git_checkout",
            wraps=verify_git_checkout,
        ) as verify:
            readiness = installer.ready_provided(
                catalog.provided_by("fixture-suite")
            )
        self.assertEqual(verify.call_count, 1)
        self.assertEqual(readiness["fixture-first"], first_executable)
        self.assertEqual(readiness["fixture-second"], sibling_executable)
        self.assertEqual(
            [path.name for path in data.iterdir()], ["fixture-suite"]
        )

        unrelated = ContentSpec.from_mapping(
            {
                "id": "unrelated",
                "label": "Unrelated",
                "source": {"type": "system"},
                "binary": "unrelated",
            }
        )
        with self.assertRaisesRegex(InstallError, "shared installation identity"):
            installer.ready_provided((first, unrelated))

    def test_schema_two_rejects_invalid_or_ambiguous_packages(self) -> None:
        package = {
            "id": "fixture-suite",
            "source": {
                "type": "git",
                "repository": "fixture",
                "ref": "a" * 40,
            },
        }
        entry = {
            "id": "fixture",
            "label": "Fixture",
            "kind": "app",
            "package": "fixture-suite",
            "binary": "fixture",
        }
        invalid = (
            {"schema_version": 1, "packages": [package], "content": []},
            {"schema_version": 2, "packages": {}, "content": []},
            {
                "schema_version": 2,
                "packages": [package, package],
                "content": [entry],
            },
            {
                "schema_version": 2,
                "packages": [{**package, "unknown": True}],
                "content": [entry],
            },
            {
                "schema_version": 2,
                "packages": [
                    {"id": "fixture-suite", "source": {"type": "system"}}
                ],
                "content": [entry],
            },
            {
                "schema_version": 2,
                "packages": [package],
                "content": [{**entry, "package": "missing"}],
            },
            {
                "schema_version": 2,
                "packages": [package],
                "content": [
                    {
                        **entry,
                        "source": {"type": "system"},
                    }
                ],
            },
            {
                "schema_version": 2,
                "packages": [package],
                "content": [{**entry, "build": ["make", "all"]}],
            },
            {
                "schema_version": 2,
                "packages": [package],
                "content": [],
            },
        )
        for payload in invalid:
            with self.subTest(payload=payload), self.assertRaises(CatalogError):
                Catalog.from_mapping(payload)

        collision = {
            "schema_version": 2,
            "packages": [package],
            "content": [
                {
                    "id": "fixture-suite",
                    "label": "Conflicting direct entry",
                    "source": {
                        "type": "git",
                        "repository": "different",
                        "ref": "b" * 40,
                    },
                    "binary": "fixture",
                }
            ],
        }
        with self.assertRaisesRegex(CatalogError, "conflicts"):
            Catalog.from_mapping(collision)

        direct = PackageSpec.from_mapping(package)
        flattened = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {
                    "type": "git",
                    "repository": "different",
                    "ref": "b" * 40,
                },
                "binary": "fixture",
            }
        )
        flattened = ContentSpec(
            **{
                **flattened.__dict__,
                "package_id": "fixture-suite",
            }
        )
        with self.assertRaisesRegex(CatalogError, "does not match"):
            Catalog((flattened,), 2, packages=(direct,))

    def test_schema_three_application_actions_inputs_and_lifecycle(self) -> None:
        catalog = Catalog.from_mapping(
            {
                "schema_version": 3,
                "content": [
                    {
                        "id": "system-center",
                        "label": "System Center",
                        "kind": "app",
                        "source": {"type": "system"},
                        "command": ["kilix-system-center"],
                        "capabilities": ["system-read"],
                        "actions": {
                            "memory": {
                                "argv": ["--place", "Memory"],
                                "description": "Open memory status",
                            },
                            "open": {
                                "argv": ["--open"],
                                "accepts_input": True,
                            },
                        },
                        "accepts": ["application/json", "directory"],
                        "lifecycle": {
                            "single_instance": True,
                            "requires_kilix_session": False,
                            "degrades_inplace": True,
                            "preserve_on_failure": True,
                            "startup_timeout_seconds": 15,
                        },
                    }
                ],
            }
        )
        spec = catalog.require("system-center")
        self.assertEqual(spec.command, ("kilix-system-center",))
        self.assertEqual(spec.accepts, ("application/json", "directory"))
        self.assertEqual(spec.require_action("memory").argv, ("--place", "Memory"))
        self.assertFalse(spec.require_action("memory").accepts_input)
        self.assertTrue(spec.require_action("open").accepts_input)
        self.assertEqual(
            spec.lifecycle,
            LifecycleSpec(
                single_instance=True,
                startup_timeout_seconds=15,
            ),
        )
        self.assertIsInstance(spec.actions[0], ActionSpec)
        with self.assertRaisesRegex(CatalogError, "unknown application action"):
            spec.require_action("missing")

    def test_schema_three_rejects_ambiguous_or_malformed_metadata(self) -> None:
        base = {
            "id": "fixture",
            "label": "Fixture",
            "kind": "app",
            "source": {"type": "system"},
            "command": ["fixture"],
        }
        invalid = (
            {"schema_version": 2, "content": [base]},
            {
                "schema_version": 3,
                "content": [{**base, "command": []}],
            },
            {
                "schema_version": 3,
                "content": [{**base, "binary": "fixture"}],
            },
            {
                "schema_version": 3,
                "content": [{**base, "actions": []}],
            },
            {
                "schema_version": 3,
                "content": [
                    {**base, "actions": {"open": {"accepts_input": 1}}}
                ],
            },
            {
                "schema_version": 3,
                "content": [
                    {**base, "lifecycle": {"single_instance": "yes"}}
                ],
            },
            {
                "schema_version": 3,
                "content": [
                    {**base, "lifecycle": {"startup_timeout_seconds": 3601}}
                ],
            },
        )
        for payload in invalid:
            with self.subTest(payload=payload), self.assertRaises(CatalogError):
                Catalog.from_mapping(payload)

    def _git_fixture(self) -> tuple[Path, str]:
        dependency = self.root / "dependency"
        dependency.mkdir()
        (dependency / "value.txt").write_text("dependency\n")
        run("git", "init", "--quiet", cwd=dependency)
        run("git", "config", "user.name", "Fixture", cwd=dependency)
        run("git", "config", "user.email", "fixture@example.invalid", cwd=dependency)
        run("git", "add", "value.txt", cwd=dependency)
        run("git", "commit", "--quiet", "-m", "dependency", cwd=dependency)

        source = self.root / "source"
        source.mkdir()
        (source / "fixture").write_text("#!/bin/sh\nexit 0\n")
        os.chmod(source / "fixture", 0o755)
        run("git", "init", "--quiet", cwd=source)
        run("git", "config", "user.name", "Fixture", cwd=source)
        run("git", "config", "user.email", "fixture@example.invalid", cwd=source)
        run("git", "add", "fixture", cwd=source)
        subprocess.run(
            [
                "git",
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "--quiet",
                str(dependency),
                "third_party/dependency",
            ],
            cwd=source,
            check=True,
            capture_output=True,
            text=True,
        )
        run("git", "commit", "--quiet", "-m", "fixture", cwd=source)
        return source, run("git", "rev-parse", "HEAD", cwd=source)

    def test_git_install_is_recursive_pinned_and_atomic(self) -> None:
        source, ref = self._git_fixture()
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "git", "repository": str(source), "ref": ref},
                "binary": "fixture",
            }
        )
        data = self.root / "data"
        env = dict(os.environ, GIT_ALLOW_PROTOCOL="file")
        installer = Installer(str(data), env=env)
        executable = installer.ensure(spec)
        self.assertEqual(executable, str(data / "fixture" / "fixture"))
        self.assertTrue(
            (data / "fixture" / "third_party/dependency/value.txt").is_file()
        )
        self.assertEqual(installer.ready(spec), executable)
        self.assertFalse(
            any(path.name.startswith(".fixture.install-") for path in data.iterdir())
        )

        run(
            "git",
            "remote",
            "set-url",
            "origin",
            str(source) + "-wrong",
            cwd=data / "fixture",
        )
        self.assertIsNone(installer.ready(spec))
        run("git", "remote", "set-url", "origin", str(source), cwd=data / "fixture")
        dependency_file = data / "fixture" / "third_party/dependency/value.txt"
        dependency_file.write_text("modified dependency\n", encoding="utf-8")
        self.assertIsNone(installer.ready(spec))
        run(
            "git",
            "checkout",
            "--",
            "value.txt",
            cwd=data / "fixture" / "third_party/dependency",
        )
        with (data / "fixture" / "fixture").open("a") as stream:
            stream.write("# modified\n")
        self.assertIsNone(installer.ready(spec))
        with self.assertRaises(InstallError):
            installer.ensure(spec)

    def test_configured_git_checkout_is_verified_but_plain_override_is_trusted(
        self,
    ) -> None:
        source, ref = self._git_fixture()
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "git", "repository": str(source), "ref": ref},
                "binary": "fixture",
            }
        )
        installed_root = self.root / "installed"
        installer = Installer(
            str(installed_root), env=dict(os.environ, GIT_ALLOW_PROTOCOL="file")
        )
        selected = Path(installer.ensure(spec))
        configured = Installer(str(self.root / "different-root"))
        self.assertEqual(configured.ready(spec, str(selected.parent)), str(selected))

        run("git", "remote", "set-url", "origin", "wrong", cwd=selected.parent)
        self.assertIsNone(configured.ready(spec, str(selected.parent)))
        run("git", "remote", "set-url", "origin", str(source), cwd=selected.parent)
        run("git", "switch", "--quiet", "-c", "attached", cwd=selected.parent)
        self.assertIsNone(configured.ready(spec, str(selected.parent)))

        unmanaged = self.root / "unmanaged"
        unmanaged.mkdir()
        (unmanaged / "fixture").write_text("executable", encoding="utf-8")
        (unmanaged / "fixture").chmod(0o755)
        self.assertEqual(
            configured.ready(spec, str(unmanaged)), str(unmanaged / "fixture")
        )

    def test_git_verification_rejects_symlinked_metadata_and_ignores_redirect_env(
        self,
    ) -> None:
        source, ref = self._git_fixture()
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "git", "repository": str(source), "ref": ref},
                "binary": "fixture",
            }
        )
        installer = Installer(
            str(self.root / "data"), env=dict(os.environ, GIT_ALLOW_PROTOCOL="file")
        )
        selected = Path(installer.ensure(spec)).parent
        with mock.patch.dict(os.environ, {"GIT_DIR": str(source / ".git")}):
            verify_git_checkout(str(source), ref, str(selected))

        external_git = self.root / "external-git"
        (selected / ".git").rename(external_git)
        (selected / ".git").symlink_to(external_git, target_is_directory=True)
        with self.assertRaises(InstallError):
            verify_git_checkout(str(source), ref, str(selected))

    def test_git_install_ignores_inherited_config_templates_and_exec_paths(
        self,
    ) -> None:
        source, ref = self._git_fixture()
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "git", "repository": str(source), "ref": ref},
                "binary": "fixture",
            }
        )
        sentinel = self.root / "inherited-hook-ran"
        hooks = self.root / "hooks"
        hooks.mkdir()
        hook = hooks / "post-checkout"
        hook.write_text(
            f"#!/bin/sh\n: > {shlex.quote(str(sentinel))}\n", encoding="utf-8"
        )
        hook.chmod(0o755)
        template = self.root / "template"
        (template / "hooks").mkdir(parents=True)
        (template / "hooks" / "post-checkout").symlink_to(hook)
        global_config = self.root / "global.gitconfig"
        global_config.write_text(
            f"[core]\n\thooksPath = {hooks}\n"
            f'[url "{self.root / "redirected"}"]\n'
            f"\tinsteadOf = {source}\n",
            encoding="utf-8",
        )
        empty_exec_path = self.root / "empty-git-exec-path"
        empty_exec_path.mkdir()
        environment = dict(
            os.environ,
            GIT_ALLOW_PROTOCOL="file:ext",
            GIT_CONFIG_COUNT="1",
            GIT_CONFIG_GLOBAL=str(global_config),
            GIT_CONFIG_KEY_0="core.hooksPath",
            GIT_CONFIG_VALUE_0=str(hooks),
            GIT_EXEC_PATH=str(empty_exec_path),
            GIT_TEMPLATE_DIR=str(template),
            SSH_ASKPASS=str(hook),
        )
        installer = Installer(str(self.root / "data"), env=environment)

        executable = installer.ensure(spec)

        self.assertTrue(os.access(executable, os.X_OK))
        self.assertFalse(sentinel.exists())

    def test_failed_git_fetch_leaves_no_selected_or_partial_tree(self) -> None:
        source, _ref = self._git_fixture()
        spec = ContentSpec.from_mapping(
            {
                "id": "missing",
                "label": "Missing",
                "source": {"type": "git", "repository": str(source), "ref": "f" * 40},
                "binary": "fixture",
            }
        )
        data = self.root / "data"
        installer = Installer(
            str(data), env=dict(os.environ, GIT_ALLOW_PROTOCOL="file")
        )
        with self.assertRaises(InstallError):
            installer.ensure(spec)
        self.assertFalse((data / "missing").exists())
        self.assertFalse(
            any(path.name.startswith(".missing.install-") for path in data.iterdir())
        )

    @NEEDS_EXCHANGE
    def test_clean_stale_git_checkout_updates_atomically(self) -> None:
        source, first_ref = self._git_fixture()
        first = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {
                    "type": "git",
                    "repository": str(source),
                    "ref": first_ref,
                },
                "binary": "fixture",
            }
        )
        data = self.root / "data"
        installer = Installer(
            str(data), env=dict(os.environ, GIT_ALLOW_PROTOCOL="file")
        )
        selected = Path(installer.ensure(first))
        (source / "fixture").write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
        run("git", "add", "fixture", cwd=source)
        run("git", "commit", "--quiet", "-m", "second", cwd=source)
        second_ref = run("git", "rev-parse", "HEAD", cwd=source)
        second = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {
                    "type": "git",
                    "repository": str(source),
                    "ref": second_ref,
                },
                "binary": "fixture",
            }
        )

        self.assertEqual(installer.ensure(second), str(selected))
        self.assertIn("exit 2", selected.read_text(encoding="utf-8"))
        self.assertEqual(
            run("git", "rev-parse", "HEAD", cwd=selected.parent), second_ref
        )
        self.assertFalse(
            any(path.name.startswith(".fixture.install-") for path in data.iterdir())
        )

    def test_successful_build_without_artifact_reports_build_output(self) -> None:
        spec = ContentSpec.from_mapping(
            {
                "id": "missing-output",
                "label": "Missing Output",
                "source": {"type": "system"},
                "binary": "missing-output",
                "build": [
                    sys.executable,
                    "-c",
                    "print('built only an internal archive')",
                ],
            }
        )
        installer = Installer(str(self.root / "data"))
        with self.assertRaisesRegex(InstallError, "built only an internal archive"):
            installer._build(spec, str(self.root), lambda _message: None)

    def test_git_build_removes_group_write_created_by_inherited_umask(self) -> None:
        source, _old_ref = self._git_fixture()
        nested = source / "nested"
        nested.mkdir()
        (nested / "input.txt").write_text("pinned input\n", encoding="utf-8")
        run("git", "add", "nested/input.txt", cwd=source)
        run("git", "commit", "--quiet", "-m", "nested input", cwd=source)
        ref = run("git", "rev-parse", "HEAD", cwd=source)
        script = """
import os
from pathlib import Path

paths = [Path('.')]
paths.extend(Path('.').rglob('*'))
unsafe = [str(path) for path in paths
          if not path.is_symlink() and path.stat().st_mode & 0o022]
if unsafe:
    raise SystemExit('group/other writable source: ' + ', '.join(unsafe))
"""
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "git", "repository": str(source), "ref": ref},
                "binary": "fixture",
                "build": [sys.executable, "-c", script],
            }
        )
        data = self.root / "data"
        installer = Installer(
            str(data), env=dict(os.environ, GIT_ALLOW_PROTOCOL="file")
        )
        old_umask = os.umask(0o002)
        try:
            executable = Path(installer.ensure(spec))
        finally:
            os.umask(old_umask)

        self.assertEqual(executable, data / "fixture" / "fixture")
        selected = executable.parent
        self.assertFalse(
            [
                path
                for path in (selected, *selected.rglob("*"))
                if ".git" not in path.relative_to(selected).parts
                and not path.is_symlink()
                and path.stat().st_mode & 0o022
            ]
        )

    def test_build_uses_private_temporary_cache_and_removes_it(self) -> None:
        inherited_cache = self.root / "shared-cache"
        inherited_cache.mkdir(mode=0o775)
        inherited_cache.chmod(0o775)
        directory = self.root / "build"
        directory.mkdir()
        script = (
            "import json, os, pathlib, stat\n"
            "cache = pathlib.Path(os.environ['XDG_CACHE_HOME'])\n"
            "pathlib.Path('build-env.json').write_text(json.dumps({"
            "'cache': str(cache), 'mode': stat.S_IMODE(cache.stat().st_mode), "
            "'preserved': os.environ.get('BUILD_ENV_PRESERVED')}))\n"
            "pathlib.Path('fixture').write_text('#!/bin/sh\\nexit 0\\n')\n"
            "pathlib.Path('fixture').chmod(0o755)\n"
        )
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "system"},
                "binary": "fixture",
                "build": [sys.executable, "-c", script],
            }
        )
        installer = Installer(
            str(self.root),
            env={
                **os.environ,
                "XDG_CACHE_HOME": str(inherited_cache),
                "BUILD_ENV_PRESERVED": "yes",
            },
        )

        installer._build(spec, str(directory), lambda _message: None)

        result = json.loads((directory / "build-env.json").read_text())
        self.assertNotEqual(result["cache"], str(inherited_cache))
        self.assertEqual(Path(result["cache"]).parent, self.root)
        self.assertEqual(result["mode"], 0o700)
        self.assertEqual(result["preserved"], "yes")
        self.assertFalse(Path(result["cache"]).exists())
        self.assertFalse(
            any(p.name.startswith(".build-cache-") for p in self.root.iterdir())
        )

    def test_failed_build_removes_private_cache(self) -> None:
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "system"},
                "binary": "fixture",
                "build": [sys.executable, "-c", "raise SystemExit(7)"],
            }
        )
        with self.assertRaisesRegex(InstallError, "build failed"):
            Installer(str(self.root))._build(
                spec, str(self.root), lambda _message: None
            )
        self.assertFalse(
            any(p.name.startswith(".build-cache-") for p in self.root.iterdir())
        )

    @NEEDS_EXCHANGE
    def test_interrupted_empty_git_init_is_replaced_atomically(self) -> None:
        source, ref = self._git_fixture()
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "git", "repository": str(source), "ref": ref},
                "binary": "fixture",
            }
        )
        data = self.root / "data"
        interrupted = data / "fixture"
        interrupted.mkdir(parents=True)
        run("git", "init", "--quiet", cwd=interrupted)

        installer = Installer(
            str(data), env=dict(os.environ, GIT_ALLOW_PROTOCOL="file")
        )
        executable = installer.ensure(spec)

        self.assertEqual(executable, str(interrupted / "fixture"))
        self.assertEqual(run("git", "rev-parse", "HEAD", cwd=interrupted), ref)
        self.assertFalse(
            any(path.name.startswith(".fixture.install-") for path in data.iterdir())
        )

    def test_interrupted_git_init_with_untracked_file_is_preserved(self) -> None:
        source, ref = self._git_fixture()
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "git", "repository": str(source), "ref": ref},
                "binary": "fixture",
            }
        )
        data = self.root / "data"
        interrupted = data / "fixture"
        interrupted.mkdir(parents=True)
        run("git", "init", "--quiet", cwd=interrupted)
        sentinel = interrupted / "personal.txt"
        sentinel.write_text("keep", encoding="utf-8")

        installer = Installer(
            str(data), env=dict(os.environ, GIT_ALLOW_PROTOCOL="file")
        )
        with self.assertRaises(InstallError):
            installer.ensure(spec)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

    def test_installer_rejects_paths_from_direct_unvalidated_specs(self) -> None:
        installer = Installer(str(self.root / "data"))
        escaped_id = ContentSpec(
            "../escape", "Fixture", "game", "", "", "system", binary="fixture"
        )
        with self.assertRaises(InstallError):
            installer.destination(escaped_id)
        escaped_package = ContentSpec(
            "fixture", "Fixture", "game", "", "", "system",
            binary="fixture", package_id="../escape"
        )
        with self.assertRaises(InstallError):
            installer.destination(escaped_package)
        escaped_binary = ContentSpec(
            "fixture", "Fixture", "game", "", "", "system", binary="../escape"
        )
        with self.assertRaises(InstallError):
            installer.executable(escaped_binary)

    @NEEDS_EXCHANGE
    def test_replacement_uses_exchange_without_hiding_destination(self) -> None:
        data = self.root / "data"
        destination = data / "fixture"
        stage = data / ".fixture.install-test"
        destination.mkdir(parents=True)
        stage.mkdir()
        (destination / "value").write_text("old")
        (stage / "value").write_text("new")
        installer = Installer(str(data))
        observations: list[bool] = []

        def observed_exchange(first: str, second: str) -> None:
            observations.append(os.path.isdir(second))
            _rename_exchange(first, second)
            observations.append(os.path.isdir(second))

        with mock.patch(
            "kilix_content.install._rename_exchange", side_effect=observed_exchange
        ):
            installer._replace_stage(str(stage), str(destination))

        self.assertEqual(observations, [True, True])
        self.assertEqual((destination / "value").read_text(), "new")
        self.assertFalse(stage.exists())

    def test_selection_retargets_untracked_build_paths_only(self) -> None:
        data = self.root / "data"
        destination = data / "playalong"
        stage = data / ".playalong.install-test"
        script_dir = stage / ".venv" / "bin"
        script_dir.mkdir(parents=True)
        launcher = script_dir / "kilix-playalong"
        launcher.write_text(f"#!{stage}/.venv/bin/python\n", encoding="utf-8")
        pointer = stage / ".venv" / "lib" / "app.pth"
        pointer.parent.mkdir()
        pointer.write_text(f"{stage}/src\n", encoding="utf-8")
        binary = stage / "tool.so"
        binary.write_bytes(b"\x00" + str(stage).encode() + b"\x00")
        tracked = stage / "README"
        tracked.write_text(f"built at {stage}\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q"], cwd=stage, check=True)
        subprocess.run(["git", "add", "README"], cwd=stage, check=True)
        installer = Installer(str(data))
        installer._replace_stage(str(stage), str(destination))
        selected = destination / ".venv" / "bin" / "kilix-playalong"
        self.assertEqual(
            selected.read_text(encoding="utf-8"),
            f"#!{destination}/.venv/bin/python\n",
        )
        self.assertEqual(
            (destination / ".venv" / "lib" / "app.pth").read_text(encoding="utf-8"),
            f"{destination}/src\n",
        )
        self.assertIn(str(stage).encode(), (destination / "tool.so").read_bytes())
        self.assertEqual(
            (destination / "README").read_text(encoding="utf-8"),
            f"built at {stage}\n",
        )

    def test_failed_exchange_preserves_selected_destination(self) -> None:
        data = self.root / "data"
        destination = data / "fixture"
        stage = data / ".fixture.install-test"
        destination.mkdir(parents=True)
        stage.mkdir()
        (destination / "value").write_text("old")
        (stage / "value").write_text("new")
        installer = Installer(str(data))

        with (
            mock.patch(
                "kilix_content.install._rename_exchange",
                side_effect=OSError(errno.ENOSYS, "unsupported"),
            ),
            self.assertRaises(InstallError),
        ):
            installer._replace_stage(str(stage), str(destination))

        self.assertEqual((destination / "value").read_text(), "old")
        self.assertEqual((stage / "value").read_text(), "new")

    def test_archive_extractors_reject_traversal_and_links(self) -> None:
        destination = self.root / "out"
        destination.mkdir()
        payload = self.root / "bad.tar"
        with tarfile.open(payload, "w") as archive:
            info = tarfile.TarInfo("../escape")
            info.size = 1
            archive.addfile(info, io.BytesIO(b"x"))
        with tarfile.open(payload) as archive, self.assertRaises(InstallError):
            safe_extract_tar(archive, str(destination))

        zipped = self.root / "bad.zip"
        with zipfile.ZipFile(zipped, "w") as archive:
            archive.writestr("../escape", b"x")
        with zipfile.ZipFile(zipped) as archive, self.assertRaises(InstallError):
            safe_extract_zip(archive, str(destination))
        self.assertFalse((self.root / "escape").exists())

        linked_tar = self.root / "linked.tar"
        with tarfile.open(linked_tar, "w") as archive:
            info = tarfile.TarInfo("link")
            info.type = tarfile.SYMTYPE
            info.linkname = "target"
            archive.addfile(info)
        with tarfile.open(linked_tar) as archive, self.assertRaises(InstallError):
            safe_extract_tar(archive, str(destination))

        linked_zip = self.root / "linked.zip"
        with zipfile.ZipFile(linked_zip, "w") as archive:
            info = zipfile.ZipInfo("link")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "target")
        with zipfile.ZipFile(linked_zip) as archive, self.assertRaises(InstallError):
            safe_extract_zip(archive, str(destination))

    def test_archive_extractors_bound_output_and_normalize_collisions(self) -> None:
        payload = self.root / "payload.tar"
        with tarfile.open(payload, "w") as archive:
            info = tarfile.TarInfo("value")
            info.size = 1
            archive.addfile(info, io.BytesIO(b"x"))
        destination = self.root / "tar-out"
        destination.mkdir()
        with (
            tarfile.open(payload) as archive,
            self.assertRaisesRegex(InstallError, "safety limit"),
        ):
            safe_extract_tar(archive, str(destination), max_bytes=0)

        conflict = self.root / "conflict.tar"
        with tarfile.open(conflict, "w") as archive:
            directory = tarfile.TarInfo("same")
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            regular = tarfile.TarInfo("same")
            regular.size = 1
            archive.addfile(regular, io.BytesIO(b"x"))
        collision_out = self.root / "collision-out"
        collision_out.mkdir()
        with tarfile.open(conflict) as archive, self.assertRaises(InstallError):
            safe_extract_tar(archive, str(collision_out))

        zipped = self.root / "bounded.zip"
        with zipfile.ZipFile(zipped, "w") as archive:
            archive.writestr("value", b"x")
        zip_out = self.root / "zip-out"
        zip_out.mkdir()
        with (
            zipfile.ZipFile(zipped) as archive,
            self.assertRaisesRegex(InstallError, "safety limit"),
        ):
            safe_extract_zip(archive, str(zip_out), max_bytes=0)

    def test_archive_installer_selects_verified_executable_without_partial_tree(
        self,
    ) -> None:
        payload = self.root / "fixture.tar"
        body = b"#!/bin/sh\nexit 0\n"
        with tarfile.open(payload, "w") as archive:
            info = tarfile.TarInfo("fixture")
            info.mode = 0o755
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
        digest = hashlib.sha256(payload.read_bytes()).hexdigest()
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {
                    "type": "archive",
                    "urls": [payload.as_uri()],
                    "sha256": digest,
                },
                "binary": "fixture",
            }
        )
        data = self.root / "data"
        installer = Installer(str(data))
        executable = installer.ensure(spec)
        self.assertEqual(executable, str(data / "fixture/fixture"))
        self.assertEqual(Path(executable).read_bytes(), body)
        self.assertEqual(installer.ensure(spec), executable)
        self.assertFalse(
            any(path.name.startswith(".fixture.install-") for path in data.iterdir())
        )

    def _archive_fixture_spec(self) -> ContentSpec:
        payload = self.root / "fixture.tar"
        body = b"#!/bin/sh\nexit 0\n"
        with tarfile.open(payload, "w") as archive:
            info = tarfile.TarInfo("fixture")
            info.mode = 0o755
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
        digest = hashlib.sha256(payload.read_bytes()).hexdigest()
        return ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {
                    "type": "archive",
                    "urls": [payload.as_uri()],
                    "sha256": digest,
                },
                "binary": "fixture",
            }
        )

    def test_install_lock_excludes_other_processes_and_reenters(self) -> None:
        data = self.root / "data"
        installer = Installer(str(data))
        lock_path = data / ".fixture.lock"
        probe = [
            sys.executable,
            "-c",
            (
                "import fcntl, os, sys\n"
                "descriptor = os.open(sys.argv[1], os.O_RDWR)\n"
                "try:\n"
                "    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                "except OSError:\n"
                "    raise SystemExit(3)\n"
                "raise SystemExit(0)\n"
            ),
            str(lock_path),
        ]
        with installer._install_lock("fixture"):
            with installer._install_lock("fixture"):  # re-entry must not deadlock
                held = subprocess.run(probe, check=False)
        self.assertEqual(held.returncode, 3)
        self.assertFalse(lock_path.exists())  # released locks leave no residue

    def test_ensure_adopts_content_selected_while_awaiting_the_lock(self) -> None:
        spec = self._archive_fixture_spec()
        data = self.root / "data"
        installer = Installer(str(data))
        selected = str(data / "fixture" / "fixture")
        with (
            mock.patch.object(installer, "ready", side_effect=[None, selected]),
            mock.patch.object(
                installer,
                "_ensure_archive",
                side_effect=AssertionError("rebuilt an installation another "
                                           "process already selected"),
            ),
        ):
            self.assertEqual(installer.ensure(spec), selected)

    def test_concurrent_ensures_share_one_installation(self) -> None:
        spec = self._archive_fixture_spec()
        data = self.root / "data"
        installer = Installer(str(data))
        results: list[str] = []
        failures: list[BaseException] = []

        def ensure() -> None:
            try:
                results.append(installer.ensure(spec))
            except BaseException as exc:  # noqa: BLE001 -- surfaced by the test
                failures.append(exc)

        threads = [threading.Thread(target=ensure) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(failures, [])
        self.assertEqual(results, [str(data / "fixture" / "fixture")] * 2)
        self.assertFalse(
            any(path.name.startswith(".fixture.install-") for path in data.iterdir())
        )

    @NEEDS_EXCHANGE
    def test_selection_retries_as_exchange_when_the_destination_appears(self) -> None:
        data = self.root / "data"
        destination = data / "fixture"
        stage = data / ".fixture.install-test"
        destination.mkdir(parents=True)
        stage.mkdir()
        (destination / "value").write_text("old")
        (stage / "value").write_text("new")
        installer = Installer(str(data))
        real_lexists = os.path.lexists

        def racing_lexists(path: str) -> bool:
            if path == str(destination):
                return False  # the concurrent selection has not landed yet
            return real_lexists(path)

        with mock.patch(
            "kilix_content.install.os.path.lexists", side_effect=racing_lexists
        ):
            installer._replace_stage(str(stage), str(destination))
        self.assertEqual((destination / "value").read_text(), "new")
        self.assertFalse(stage.exists())

    def test_staging_failures_are_normalized_and_leave_no_residue(self) -> None:
        archive_spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {
                    "type": "archive",
                    "urls": [(self.root / "unused.tar").as_uri()],
                    "sha256": "0" * 64,
                },
                "binary": "fixture",
            }
        )
        data = self.root / "data"
        installer = Installer(str(data))

        exhausted = OSError(errno.ENOSPC, "No space left on device")
        with mock.patch(
            "kilix_content.install.tempfile.mkdtemp", side_effect=exhausted
        ):
            with self.assertRaisesRegex(InstallError, "staging directory"):
                installer.ensure(archive_spec)
        self.assertFalse(
            any(path.name.startswith(".fixture.install-") for path in data.iterdir())
        )

        real_mkdir = os.mkdir

        def failing_mkdir(path: str, *args: object, **kwargs: object) -> None:
            if os.path.basename(path) == "content":
                raise OSError(errno.ENOSPC, "No space left on device")
            real_mkdir(path, *args, **kwargs)

        with mock.patch("kilix_content.install.os.mkdir", side_effect=failing_mkdir):
            with self.assertRaises(InstallError):
                installer.ensure(archive_spec)
        self.assertFalse(
            any(path.name.startswith(".fixture.install-") for path in data.iterdir())
        )

        git_spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {
                    "type": "git",
                    "repository": str(self.root / "unused-repository"),
                    "ref": "a" * 40,
                },
                "binary": "fixture",
            }
        )
        with mock.patch(
            "kilix_content.install.tempfile.mkdtemp", side_effect=exhausted
        ):
            with self.assertRaisesRegex(InstallError, "staging directory"):
                installer.ensure(git_spec)
        self.assertFalse(
            any(path.name.startswith(".fixture.install-") for path in data.iterdir())
        )

    def test_download_validates_checksum(self) -> None:
        source = self.root / "payload"
        source.write_bytes(b"payload")
        destination = self.root / "download"
        digest = hashlib.sha256(b"payload").hexdigest()
        download(source.as_uri(), str(destination), expected_sha256=digest)
        self.assertEqual(destination.read_bytes(), b"payload")
        destination.write_bytes(b"preserve")
        with self.assertRaises(InstallError):
            download(source.as_uri(), str(destination), expected_sha256="0" * 64)
        self.assertEqual(destination.read_bytes(), b"preserve")

    def test_download_advances_to_the_first_working_mirror(self) -> None:
        good = self.root / "payload"
        good.write_bytes(b"payload")
        digest = hashlib.sha256(b"payload").hexdigest()
        destination = self.root / "download"

        unreachable = (self.root / "absent-mirror").as_uri()
        download((unreachable, good.as_uri()), str(destination), expected_sha256=digest)
        self.assertEqual(destination.read_bytes(), b"payload")
        self.assertFalse(any(".download-" in path.name for path in self.root.iterdir()))

        destination.unlink()
        corrupt = self.root / "corrupt"
        corrupt.write_bytes(b"corrupt")
        download(
            (corrupt.as_uri(), good.as_uri()), str(destination), expected_sha256=digest
        )
        self.assertEqual(destination.read_bytes(), b"payload")
        self.assertFalse(any(".download-" in path.name for path in self.root.iterdir()))

    def test_failing_mirrors_report_the_last_error_and_leave_no_residue(self) -> None:
        first = (self.root / "first-absent").as_uri()
        last = (self.root / "last-absent").as_uri()
        destination = self.root / "download"
        with self.assertRaises(InstallError) as raised:
            download((first, last), str(destination))
        self.assertIn("last-absent", str(raised.exception))
        self.assertNotIn("first-absent", str(raised.exception))
        self.assertFalse(destination.exists())
        self.assertFalse(any(".download-" in path.name for path in self.root.iterdir()))

    def test_download_replaces_symlink_atomically_without_touching_target(self) -> None:
        source = self.root / "payload"
        source.write_bytes(b"payload")
        digest = hashlib.sha256(b"payload").hexdigest()
        victim = self.root / "victim"
        victim.write_bytes(b"keep")
        destination = self.root / "download"
        destination.symlink_to(victim)

        with mock.patch(
            "kilix_content.install.sha256_file",
            side_effect=AssertionError("second hash pass"),
        ):
            download(source.as_uri(), str(destination), expected_sha256=digest)
        self.assertFalse(destination.is_symlink())
        self.assertEqual(destination.read_bytes(), b"payload")
        self.assertEqual(victim.read_bytes(), b"keep")
        self.assertFalse(any(".download-" in path.name for path in self.root.iterdir()))

    def test_download_requires_a_candidate_and_build_spawn_errors_are_normalized(
        self,
    ) -> None:
        with self.assertRaises(InstallError):
            download((), str(self.root / "download"))
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "system"},
                "binary": "fixture",
                "build": ["definitely-no-such-kilix-content-command"],
                "dependency_hint": "install the fixture builder",
            }
        )
        with self.assertRaisesRegex(InstallError, "install the fixture builder"):
            Installer(str(self.root / "data"))._build(
                spec, str(self.root), lambda _message: None
            )

    def test_build_diagnostics_are_tail_bounded(self) -> None:
        writer = (
            "import os,sys\n"
            "block=b'x'*65536\n"
            "for _ in range(32): os.write(sys.stdout.fileno(),block)\n"
            "print('tail marker')\n"
            "raise SystemExit(7)\n"
        )
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "system"},
                "binary": "fixture",
                "build": [sys.executable, "-c", writer],
            }
        )
        with self.assertRaises(InstallError) as raised:
            Installer(str(self.root / "data"))._build(
                spec, str(self.root), lambda _message: None
            )
        message = str(raised.exception)
        self.assertLessEqual(len(message), 1024)
        self.assertIn("tail marker", message)

    def test_command_timeout_is_validated_and_bounds_stalled_builds(self) -> None:
        data = self.root / "data"
        for invalid in (0, -5, float("nan"), float("inf"), True, "60"):
            with self.assertRaises(InstallError):
                Installer(str(data), command_timeout=invalid)
        self.assertIsNone(Installer(str(data), command_timeout=None).command_timeout)
        self.assertEqual(Installer(str(data)).command_timeout, 3600.0)

        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {"type": "system"},
                "binary": "fixture",
                "build": [
                    sys.executable,
                    "-c",
                    "import time; print('tail marker', flush=True); time.sleep(60)",
                ],
            }
        )
        installer = Installer(str(data), command_timeout=0.5)
        started = time.monotonic()
        with self.assertRaisesRegex(InstallError, "timed out") as raised:
            installer._build(spec, str(self.root), lambda _message: None)
        self.assertLess(time.monotonic() - started, 30)
        self.assertIn("tail marker", str(raised.exception))

    def test_timeout_kills_the_whole_build_process_group(self) -> None:
        script = (
            "import subprocess, sys, time\n"
            "child = subprocess.Popen(\n"
            "    [sys.executable, '-c', 'import time; time.sleep(120)']\n"
            ")\n"
            "print(child.pid, flush=True)\n"
            "time.sleep(120)\n"
        )
        started = time.monotonic()
        with self.assertRaisesRegex(InstallError, "timed out") as raised:
            _run_with_tail(
                [sys.executable, "-c", script],
                cwd=str(self.root),
                env=dict(os.environ),
                timeout=2,
            )
        self.assertLess(time.monotonic() - started, 60)
        grandchild = int(str(raised.exception).rsplit(":", 1)[-1].split()[-1])
        for _ in range(100):
            try:
                os.kill(grandchild, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            self.fail("a build child survived the timeout")

    def test_build_completes_when_a_background_child_keeps_the_pipe(self) -> None:
        script = (
            "import subprocess, sys\n"
            "child = subprocess.Popen(\n"
            "    [sys.executable, '-c', 'import time; time.sleep(30)']\n"
            ")\n"
            "print(child.pid, flush=True)\n"
        )
        started = time.monotonic()
        returncode, tail = _run_with_tail(
            [sys.executable, "-c", script],
            cwd=str(self.root),
            env=dict(os.environ),
            timeout=60,
        )
        self.assertEqual(returncode, 0)
        self.assertLess(time.monotonic() - started, 15)
        os.kill(int(tail.split()[-1]), signal.SIGKILL)

    def test_stalled_source_setup_is_bounded_and_leaves_no_residue(self) -> None:
        stub_bin = self.root / "bin"
        stub_bin.mkdir()
        stub = stub_bin / "git"
        stub.write_text("#!/bin/sh\nsleep 60\n", encoding="utf-8")
        stub.chmod(0o755)
        spec = ContentSpec.from_mapping(
            {
                "id": "fixture",
                "label": "Fixture",
                "source": {
                    "type": "git",
                    "repository": str(self.root / "unused-repository"),
                    "ref": "a" * 40,
                },
                "binary": "fixture",
            }
        )
        data = self.root / "data"
        environment = dict(
            os.environ,
            PATH=str(stub_bin) + os.pathsep + os.environ.get("PATH", os.defpath),
        )
        installer = Installer(str(data), env=environment, command_timeout=0.5)
        started = time.monotonic()
        with self.assertRaisesRegex(InstallError, "timed out"):
            installer.ensure(spec)
        self.assertLess(time.monotonic() - started, 30)
        self.assertFalse(
            any(path.name.startswith(".fixture.install-") for path in data.iterdir())
        )

    def test_json_loader_reports_malformed_catalog(self) -> None:
        path = self.root / "catalog.json"
        path.write_text(json.dumps({"schema_version": 5, "content": []}))
        with self.assertRaises(CatalogError):
            Catalog.load(path)


class NoExchangeHostTests(unittest.TestCase):
    """Without an atomic exchange an installed tree is never replaced; the
    error names the way forward, and set_aside() is that way. Exchange is
    mocked away, so this runs on every host."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data = Path(self.temp.name) / "data"
        self.destination = self.data / "fixture"
        self.destination.mkdir(parents=True)
        (self.destination / "value").write_text("old")

    def stage(self, value: str) -> Path:
        stage = Path(tempfile.mkdtemp(prefix=".fixture.install-", dir=self.data))
        (stage / "value").write_text(value)
        return stage

    def no_exchange(self):
        return mock.patch("kilix_content.install._rename_exchange",
                          side_effect=OSError(errno.ENOSYS, "renameat2 is unavailable"))

    def test_replacement_fails_closed_and_names_the_set_aside_command(self) -> None:
        stage = self.stage("new")
        with self.no_exchange(), self.assertRaises(ExchangeUnavailable) as caught:
            Installer(str(self.data))._replace_stage(str(stage), str(self.destination))
        self.assertIsInstance(caught.exception, InstallError)
        self.assertEqual(caught.exception.destination, str(self.destination))
        message = str(caught.exception)
        self.assertIn("Nothing was changed", message)
        self.assertIn(f"kilix content set-aside {shlex.quote(str(self.destination))}", message)
        self.assertEqual((self.destination / "value").read_text(), "old")
        self.assertEqual((stage / "value").read_text(), "new")

    def test_other_exchange_failures_keep_their_own_error(self) -> None:
        stage = self.stage("new")
        with mock.patch("kilix_content.install._rename_exchange",
                        side_effect=OSError(errno.EACCES, "denied")), \
                self.assertRaises(InstallError) as caught:
            Installer(str(self.data))._replace_stage(str(stage), str(self.destination))
        self.assertNotIsInstance(caught.exception, ExchangeUnavailable)

    def test_set_aside_then_the_same_install_selects_the_new_tree(self) -> None:
        installer = Installer(str(self.data))
        with self.no_exchange():
            with self.assertRaises(ExchangeUnavailable):
                installer._replace_stage(str(self.stage("new")), str(self.destination))
            aside = Path(set_aside(str(self.destination)))
            self.assertFalse(self.destination.exists())
            self.assertEqual(aside.parent, self.data)
            self.assertTrue(aside.name.startswith(".fixture.set-aside-"), aside.name)
            self.assertEqual((aside / "value").read_text(), "old")
            # With nothing installed the selection is a plain rename.
            installer._replace_stage(str(self.stage("new")), str(self.destination))
        self.assertEqual((self.destination / "value").read_text(), "new")
        self.assertEqual((aside / "value").read_text(), "old")
        self.assertFalse((self.data / ".fixture.lock").exists())

    def test_set_aside_never_overwrites_an_earlier_set_aside(self) -> None:
        with mock.patch("kilix_content.install.time.strftime", return_value="STAMP"):
            first = Path(set_aside(str(self.destination)))
            self.destination.mkdir()
            (self.destination / "value").write_text("second")
            second = Path(set_aside(str(self.destination)))
        self.assertNotEqual(first, second)
        self.assertEqual((first / "value").read_text(), "old")
        self.assertEqual((second / "value").read_text(), "second")

    def test_set_aside_refuses_what_is_not_an_installed_tree(self) -> None:
        (self.data / "file").write_text("x")
        (self.data / "link").symlink_to(self.destination)
        (self.data / ".hidden").mkdir()
        for target in (self.data / "missing", self.data / "file", self.data / "link",
                       self.data / ".hidden", Path("/")):
            with self.subTest(target=str(target)), self.assertRaises(InstallError):
                set_aside(str(target))
        self.assertEqual((self.destination / "value").read_text(), "old")


if __name__ == "__main__":
    unittest.main()
