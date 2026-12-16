"""Full Linux game releases for specific, immutable catalog revisions."""

from __future__ import annotations

import hashlib
import os
import platform
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

from . import source_carrier
from .model import ContentSpec

SYSTEM = Path("/usr/lib/kilix/games")
_GRAPHICS = ("libwayland-client.so.0", "libwayland-egl.so.1",
             "libxkbcommon.so.0", "libEGL.so.1")


@dataclass(frozen=True)
class Release:
    game: str
    revision: str
    version: str
    renderer: str
    size: int
    sha256: str
    manifest: str

    @property
    def name(self) -> str:
        return f"{self.game}-{self.version}-linux-x86_64-{self.renderer}"

    @property
    def url(self) -> str:
        return (f"https://github.com/itsmygithubacct/{self.game}/releases/"
                f"download/v{self.version}/{self.name}.tar.gz")

    def verify(self, directory: Path) -> str | None:
        """Authenticate every installed file, including the artwork and notices."""
        try:
            if not stat.S_ISDIR(directory.lstat().st_mode):
                return None
            sums = directory / "SHA256SUMS"
            info = sums.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
                return None
            data = sums.read_bytes()
            if hashlib.sha256(data).hexdigest() != self.manifest:
                return None
            expected = {}
            for line in data.decode("ascii").splitlines():
                digest, name = line.split("  ", 1)
                if name in expected or not re.fullmatch("[a-f0-9]{64}", digest):
                    return None
                expected[name] = digest
            binary = f"bin/{self.game}"
            if not {binary, "LICENSE", "NOTICE.txt"} <= expected.keys():
                return None
            # Only enumerate actual files. Never resolve a manifest entry as a path.
            pending = [directory]
            while pending:
                current = pending.pop()
                for file in current.iterdir():
                    mode = file.lstat().st_mode
                    if stat.S_ISDIR(mode):
                        pending.append(file)
                        continue
                    if not stat.S_ISREG(mode):
                        return None
                    if file == sums:
                        continue
                    name = file.relative_to(directory).as_posix()
                    if name not in expected:
                        return None
                    with file.open("rb") as stream:
                        checksum = hashlib.sha256()
                        for block in iter(lambda: stream.read(1024 * 1024), b""):
                            checksum.update(block)
                        if checksum.hexdigest() != expected.pop(name):
                            return None
            exe = directory / binary
            if not expected and os.access(exe, os.X_OK):
                return str(exe)
        except (OSError, ValueError):
            pass
        return None

    def ready(self, root: str) -> str | None:
        return self.verify(SYSTEM / self.name) or self.verify(Path(root) / self.name)


# The archive hash covers transport. The manifest hash authenticates a selection
# on subsequent offline launches without retaining the downloaded archive.
RELEASES = (
    Release(
        "kilix-billiards", "639ab93f10a703ac542f6166530c8b494c8f5127",
        "0.3.3", "terminal", 9253562,
        "430947628dd8a538133da00e8fbd2508fed4fc3b76be19e9cda1c86e43c9613c",
        "88aa7a01365ed7f67c16e65a5dfe0de8686d0932c8f04f064fbe89a41317c243",
    ),
    Release(
        "kilix-billiards", "639ab93f10a703ac542f6166530c8b494c8f5127",
        "0.3.3", "wayland", 9275703,
        "15cb17637addc7739bc7cb22a4eb259bfebb6f194c3445dc338a473b69026f66",
        "9a5d8501f4c1071ba7380fefd3d2a0be6faf441fee03acda7f454f7d317573a3",
    ),
    Release(
        "kilix-pinball", "aa7af8e4efb733f23a3f952126a623535479cbcf",
        "1.0.2", "terminal", 6920565,
        "b5f03fdef19e1306b2fd0d353adca367d84ec8763cf0ca0e737abf784ad2ef2f",
        "5f733ba2d5f8ae5c58ebecb5bc33810807b428d23bf5120350d2202e4ec68b46",
    ),
    Release(
        "kilix-pinball", "aa7af8e4efb733f23a3f952126a623535479cbcf",
        "1.0.2", "wayland", 6928298,
        "c18b879d23849b129927f4b6bb6b2e6c502b58f859c289e26c00160f238e4555",
        "8f2c248660c1a20dd2d8fb13f1a320f9a22c73421602405fa078c204094db32a",
    ),
)
_GAMES = frozenset(item.game for item in RELEASES)


def supported() -> bool:
    if sys.platform != "linux" or platform.machine() != "x86_64":
        return False
    try:
        match = re.fullmatch(r"glibc (\d+)\.(\d+)", os.confstr("CS_GNU_LIBC_VERSION") or "")
    except (AttributeError, OSError, ValueError):
        return False
    return bool(match and tuple(map(int, match.groups())) >= (2, 38))


def graphics(game: str) -> bool:
    libs = _GRAPHICS + (("libGL.so.1",) if game == "kilix-billiards" else ("libGLESv2.so.2",))
    libdirs = (Path("/usr/lib/x86_64-linux-gnu"), Path("/usr/lib64"), Path("/lib64"))
    return all(any((d / lib).is_file() for d in libdirs) for lib in libs)


def managed(spec: ContentSpec, root: str, directory: str | None) -> bool:
    """Recognize both a release directory and the desktop's saved bin directory."""
    if spec.content_id not in _GAMES or directory is None:
        return False
    path = Path(os.path.abspath(directory))
    if path.name == "bin":
        path = path.parent
    return (path.parent in (Path(root), SYSTEM)
            and path.name.startswith(spec.content_id + "-")
            and "-linux-x86_64-" in path.name)


def select(
    spec: ContentSpec, env: dict[str, str], root: str | None = None
) -> Release | None:
    """Keep Git for other games, source carriers and unsupported systems."""
    game = spec.content_id
    if (game not in _GAMES or spec.kind != "game" or spec.package_id
            or spec.source_type != "git" or spec.binary != f"bin/{game}"
            or spec.build != ("make", "all")
            or spec.repository != f"https://github.com/itsmygithubacct/{game}"):
        return None
    mode = env.get("KILIX_GAME_BUILD", "auto")
    if mode not in ("auto", "terminal", "wayland") or not supported():
        return None
    choices = {item.renderer: item for item in RELEASES
               if item.game == game and item.revision == spec.ref}
    if mode == "auto":
        # Prefer a complete, offline OS installation. A source carrier must
        # never turn into network traffic if no corresponding game is present.
        for renderer in ("wayland", "terminal"):
            item = choices.get(renderer)
            if item and os.path.lexists(SYSTEM / item.name):
                return item
        native = bool(env.get("WAYLAND_DISPLAY") and graphics(game))
        order = ("wayland", "terminal") if native else ("terminal", "wayland")
        if root is not None:
            # Both executables support terminal playback. Retain an existing
            # usable install even when the user's display session changes.
            for renderer in order:
                item = choices.get(renderer)
                if item and os.path.lexists(Path(root) / item.name):
                    return item
        if ("KILIX_SOURCE_CARRIER_MANIFEST" in env or "KILIX_SOURCE_CARRIER_SHA256" in env
                or os.path.lexists(source_carrier.DEFAULT)):
            return None
        mode = order[0]
    return choices.get(mode)
