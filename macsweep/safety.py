"""Hard safety boundaries and shared read-only filesystem utilities."""

from __future__ import annotations

import fnmatch
import os
import plistlib
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Set, Tuple, Union
from xml.parsers.expat import ExpatError

PROTECTED_HOME_REL_PATHS: Tuple[str, ...] = (
    "Applications",
    "Documents/Code",
    "Downloaded Movies",
    "Movies",
    "Music",
    "Pictures",
    "Library/Keychains",
    "Library/Application Support/1Password",
    "Library/Application Support/CloudDocs",
    "Library/Application Support/Steam",
    ".ssh",
    ".gnupg",
    ".aws",
    ".config",
    ".ollama",
    ".gemini",
    ".claude",
    ".t3",
    ".agents",
    ".Trash",
    ".local/state/macsweep",
    ".local/share/macsweep",
    ".local/bin",
)

PROTECTED_FILENAME_PATTERNS: Tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.kdbx",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
)

PROTECTED_TOP_DIRS: Tuple[str, ...] = (
    "Desktop",
    "Documents",
    "Downloads",
    "Library",
    "Public",
)


def safe_mtime(path: Path) -> float:
    try:
        return path.lstat().st_mtime
    except OSError:
        return 0.0


def is_empty_dir(path: Path) -> bool:
    if not path.is_dir() or path.is_symlink():
        return False
    try:
        return not any(path.iterdir())
    except OSError:
        return False


def measure_path_size(path: Path) -> int:
    """Measure bytes used by a file or directory without following symlinks."""
    try:
        if path.is_symlink() or path.is_file():
            return path.lstat().st_size
    except OSError:
        return 0
    total = 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for fname in files:
            try:
                total += os.lstat(os.path.join(root, fname)).st_size
            except OSError:
                continue
    return total


def safe_iterdir(directory: Path, warnings: List[str]) -> List[Path]:
    """List directory entries, recording PermissionError/OSError as a warning instead of crashing."""
    try:
        return sorted(directory.iterdir())
    except PermissionError:
        warnings.append(
            f"Permission denied scanning {directory} (grant macOS privacy access if running in background)"
        )
        return []
    except OSError as exc:
        warnings.append(f"Could not read {directory}: {exc}")
        return []


def is_subpath(child: Path, parent: Path) -> bool:
    """Return True if child is equal to or nested inside parent."""
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def has_git_boundary(path: Path, home: Path) -> bool:
    """Return True if path is a git repo or lives inside one under home."""
    resolved_home = home.resolve()
    resolved = path.resolve() if path.exists() else path.parent.resolve() / path.name

    if resolved.is_dir() and (resolved / ".git").exists():
        return True

    current = resolved.parent
    while is_subpath(current, resolved_home) and current != resolved_home:
        if (current / ".git").exists():
            return True
        current = current.parent
    return False


def matches_sensitive_name(name: str) -> bool:
    """Return True for secrets, keys, and environment files."""
    lower = name.lower()
    return any(fnmatch.fnmatch(lower, pat) for pat in PROTECTED_FILENAME_PATTERNS)


@dataclass(frozen=True)
class MountedDiskImage:
    """Metadata for a currently attached/mounted macOS disk image."""

    image_path: Path
    mount_points: Tuple[Path, ...]
    dev_entries: Tuple[str, ...] = ()


def list_mounted_disk_image_details() -> List[MountedDiskImage]:
    """Query macOS hdiutil for currently attached/mounted disk images, mount points, and devices."""
    try:
        proc = subprocess.run(
            ["/usr/bin/hdiutil", "info", "-plist"],
            capture_output=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0 or not proc.stdout:
        return []
    try:
        payload = plistlib.loads(proc.stdout)
    except (plistlib.InvalidFileException, ExpatError, ValueError, TypeError):
        return []

    details: List[MountedDiskImage] = []
    for image in payload.get("images", []):
        image_path = image.get("image-path")
        if not isinstance(image_path, str) or not image_path:
            continue
        mount_points: List[Path] = []
        dev_entries: List[str] = []
        for entity in image.get("system-entities", []):
            if not isinstance(entity, dict):
                continue
            mp = entity.get("mount-point")
            if isinstance(mp, str) and mp:
                mount_points.append(Path(mp))
            dev = entity.get("dev-entry")
            if isinstance(dev, str) and dev and dev not in dev_entries:
                dev_entries.append(dev)
        details.append(
            MountedDiskImage(
                image_path=Path(image_path).resolve(),
                mount_points=tuple(mount_points),
                dev_entries=tuple(dev_entries),
            )
        )
    return details


def list_mounted_disk_images() -> Set[Path]:
    """Query macOS hdiutil for currently mounted disk image source paths."""
    return {img.image_path for img in list_mounted_disk_image_details()}


def detach_disk_image(target: Union[Path, str]) -> bool:
    """Safely eject a disk image by device or mount point without forcing (fails cleanly if busy)."""
    try:
        proc = subprocess.run(
            ["/usr/bin/hdiutil", "detach", str(target)],
            capture_output=True,
            check=False,
            timeout=10,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class SafetyGuard:
    """Evaluates whether a path may be moved, trashed, or even suggested."""

    def __init__(
        self,
        home: Path,
        keep_paths: Iterable[str] = (),
        mounted_images: Optional[Set[Path]] = None,
    ) -> None:
        self.home = home.resolve()
        self.keep_paths: Set[Path] = {Path(p).expanduser().resolve() for p in keep_paths}
        self.protected_exact: Set[Path] = {self.home} | {
            (self.home / rel).resolve() for rel in PROTECTED_TOP_DIRS
        }
        self.protected_subtrees: Set[Path] = {
            (self.home / rel).resolve() for rel in PROTECTED_HOME_REL_PATHS
        }
        self.mounted_images: Set[Path] = (
            mounted_images if mounted_images is not None else list_mounted_disk_images()
        )

    def block_reason(self, path: Path, allow_code_root_loose: bool = False) -> Optional[str]:
        """Return a plain reason if path is protected, or None if eligible."""
        if not path.is_absolute():
            return "path is not absolute"

        lexical = Path(os.path.abspath(str(path)))
        if not is_subpath(lexical, self.home):
            return "outside home directory"

        if path.is_symlink():
            if path.exists():
                target = path.resolve()
                if not is_subpath(target, self.home):
                    return "symlink points outside home directory"
            resolved = lexical
        else:
            resolved = path.resolve() if path.exists() else lexical
            if not is_subpath(resolved, self.home):
                return "resolved path escapes home directory"

        if resolved in self.protected_exact:
            return "core user directory"

        for keep in self.keep_paths:
            if is_subpath(resolved, keep):
                return "user keep list"

        code_root = (self.home / "Documents/Code").resolve()
        for root in self.protected_subtrees:
            if allow_code_root_loose and root == code_root and resolved.parent == code_root:
                continue
            if is_subpath(resolved, root):
                return f"protected path ({root.name})"

        if matches_sensitive_name(resolved.name):
            return "sensitive credential or env file"

        if resolved in self.mounted_images:
            return "disk image is currently mounted"

        if not path.is_symlink() and has_git_boundary(resolved, self.home):
            return "inside or is a git repository"

        return None

    def is_safe_destination(self, dest: Path) -> bool:
        """Verify an organize/undo destination stays inside home and avoids symlinks."""
        if not dest.is_absolute():
            return False
        parent = dest.parent
        resolved_parent = parent.resolve() if parent.exists() else Path(os.path.abspath(str(parent)))
        if not is_subpath(resolved_parent, self.home):
            return False
        if dest.is_symlink():
            return False
        return True
