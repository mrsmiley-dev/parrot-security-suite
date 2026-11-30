"""File integrity baseline, scanning, and comparison logic."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import sqlite3
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

DEFAULT_EXCLUDES = (
    "*/.git/*",
    "*/__pycache__/*",
    "*/.venv/*",
    "*/node_modules/*",
    "*/.pytest_cache/*",
    "*.pyc",
)
CHANGE_SEVERITIES = {
    "added": "MEDIUM",
    "deleted": "HIGH",
    "modified": "HIGH",
    "permission": "MEDIUM",
    "symlink": "HIGH",
    "metadata": "LOW",
}


@dataclass(slots=True)
class Entry:
    path: str
    kind: str
    size: int
    mtime_ns: int
    mode: int
    uid: int
    gid: int
    hash: str | None = None
    target: str | None = None
    skipped: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "kind": self.kind,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "mode": oct(self.mode),
            "uid": self.uid,
            "gid": self.gid,
            "hash": self.hash,
            "target": self.target,
            "skipped": self.skipped,
        }


@dataclass(slots=True)
class Change:
    path: str
    change_type: str
    severity: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "type": self.change_type, "severity": self.severity, "detail": self.detail}


@dataclass(slots=True)
class CheckResult:
    timestamp: str
    baseline_created: str
    changes: list[Change] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scanned: int = 0
    baseline_entries: int = 0

    @property
    def changed(self) -> bool:
        return bool(self.changes)

    def summary(self) -> dict[str, int]:
        counts = {kind: 0 for kind in CHANGE_SEVERITIES}
        for change in self.changes:
            counts[change.change_type] = counts.get(change.change_type, 0) + 1
        counts["TOTAL"] = len(self.changes)
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "baseline_created": self.baseline_created,
            "changed": self.changed,
            "summary": self.summary(),
            "changes": [item.to_dict() for item in self.changes],
            "errors": self.errors,
            "scanned": self.scanned,
            "baseline_entries": self.baseline_entries,
        }


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _excluded(path: Path, patterns: Iterable[str]) -> bool:
    value = str(path)
    name = path.name
    return any(fnmatch.fnmatch(value, pattern) or fnmatch.fnmatch(name, pattern) for pattern in patterns)


def iter_paths(paths: Iterable[str | Path], excludes: Iterable[str], *, follow_symlinks: bool = False) -> Iterable[Path]:
    patterns = tuple(excludes)
    for raw_path in paths:
        root = Path(raw_path).expanduser().resolve()
        if _excluded(root, patterns):
            continue
        if root.is_file() or root.is_symlink():
            yield root
            continue
        if not root.is_dir():
            continue
        for directory, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
            dirnames[:] = sorted(name for name in dirnames if not _excluded(Path(directory) / name, patterns))
            directory_path = Path(directory)
            if not _excluded(directory_path, patterns):
                yield directory_path
            for name in sorted(filenames):
                candidate = directory_path / name
                if not _excluded(candidate, patterns):
                    yield candidate


def hash_file(path: Path, algorithm: str = "sha256", *, max_file_size: int = 100 * 1024 * 1024) -> tuple[str | None, str]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        return None, f"stat failed: {exc}"
    if size > max_file_size:
        return None, f"larger than max_file_size ({size} bytes)"
    digest = hashlib.new(algorithm)
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        return None, f"read failed: {exc}"
    return digest.hexdigest(), ""


def scan_entry(path: Path, *, algorithm: str = "sha256", max_file_size: int = 100 * 1024 * 1024) -> Entry:
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISLNK(info.st_mode):
        try:
            target = os.readlink(path)
        except OSError:
            target = ""
        return Entry(str(path), "symlink", info.st_size, info.st_mtime_ns, mode, info.st_uid, info.st_gid, target=target)
    if stat.S_ISDIR(info.st_mode):
        return Entry(str(path), "dir", info.st_size, info.st_mtime_ns, mode, info.st_uid, info.st_gid)
    if not stat.S_ISREG(info.st_mode):
        return Entry(str(path), "special", info.st_size, info.st_mtime_ns, mode, info.st_uid, info.st_gid, skipped="not a regular file")
    digest, skipped = hash_file(path, algorithm, max_file_size=max_file_size)
    return Entry(str(path), "file", info.st_size, info.st_mtime_ns, mode, info.st_uid, info.st_gid, hash=digest, skipped=skipped)


def scan_paths(
    paths: Iterable[str | Path],
    excludes: Iterable[str],
    *,
    algorithm: str = "sha256",
    max_file_size: int = 100 * 1024 * 1024,
    follow_symlinks: bool = False,
) -> tuple[dict[str, Entry], list[str]]:
    entries: dict[str, Entry] = {}
    errors: list[str] = []
    for path in iter_paths(paths, excludes, follow_symlinks=follow_symlinks):
        try:
            entry = scan_entry(path, algorithm=algorithm, max_file_size=max_file_size)
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        entries[entry.path] = entry
    return entries, errors


class BaselineDB:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self._create_schema()

    def _create_schema(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS entries (
                path TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                size INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL,
                mode INTEGER NOT NULL,
                uid INTEGER NOT NULL,
                gid INTEGER NOT NULL,
                hash TEXT,
                target TEXT,
                skipped TEXT NOT NULL DEFAULT ''
            );
            """
        )
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()

    def set_meta(self, key: str, value: str) -> None:
        self.connection.execute("INSERT INTO metadata(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
        self.connection.commit()

    def get_meta(self, key: str, default: str = "") -> str:
        row = self.connection.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def initialized(self) -> bool:
        return bool(self.get_meta("created"))

    def replace_entries(self, entries: Iterable[Entry]) -> None:
        self.connection.execute("DELETE FROM entries")
        self.connection.executemany(
            "INSERT INTO entries(path,kind,size,mtime_ns,mode,uid,gid,hash,target,skipped) VALUES(?,?,?,?,?,?,?,?,?,?)",
            [(item.path, item.kind, item.size, item.mtime_ns, item.mode, item.uid, item.gid, item.hash, item.target, item.skipped) for item in entries],
        )
        self.connection.commit()

    def load_entries(self) -> dict[str, Entry]:
        rows = self.connection.execute("SELECT * FROM entries")
        return {
            row["path"]: Entry(row["path"], row["kind"], row["size"], row["mtime_ns"], row["mode"], row["uid"], row["gid"], row["hash"], row["target"], row["skipped"])
            for row in rows
        }

    def count(self) -> int:
        return int(self.connection.execute("SELECT COUNT(*) FROM entries").fetchone()[0])


def initialize_baseline(
    database: str | Path,
    paths: list[str],
    *,
    excludes: Iterable[str] = DEFAULT_EXCLUDES,
    algorithm: str = "sha256",
    max_file_size: int = 100 * 1024 * 1024,
    follow_symlinks: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    if not paths:
        raise ValueError("At least one path is required")
    db = BaselineDB(database)
    try:
        if db.initialized() and not force:
            raise ValueError(f"Baseline already exists: {db.path}. Use update or --force.")
        exclude_patterns = tuple(excludes) + (str(db.path),)
        entries, errors = scan_paths(paths, exclude_patterns, algorithm=algorithm, max_file_size=max_file_size, follow_symlinks=follow_symlinks)
        db.replace_entries(entries.values())
        db.set_meta("created", _timestamp())
        db.set_meta("updated", _timestamp())
        db.set_meta("paths", "\n".join(str(Path(item).expanduser().resolve()) for item in paths))
        db.set_meta("excludes", "\n".join(exclude_patterns))
        db.set_meta("algorithm", algorithm)
        db.set_meta("max_file_size", str(max_file_size))
        db.set_meta("follow_symlinks", "1" if follow_symlinks else "0")
        return {"database": str(db.path), "entries": len(entries), "errors": errors, "created": db.get_meta("created")}
    finally:
        db.close()


def compare_entries(baseline: dict[str, Entry], current: dict[str, Entry]) -> list[Change]:
    changes: list[Change] = []
    for path, old in baseline.items():
        new = current.get(path)
        if new is None:
            changes.append(Change(path, "deleted", CHANGE_SEVERITIES["deleted"], "Path present in baseline is missing"))
            continue
        if old.kind != new.kind:
            changes.append(Change(path, "modified", CHANGE_SEVERITIES["modified"], f"Type changed from {old.kind} to {new.kind}"))
            continue
        if old.kind == "symlink" and old.target != new.target:
            changes.append(Change(path, "symlink", CHANGE_SEVERITIES["symlink"], f"Symlink target changed from {old.target!r} to {new.target!r}"))
        if old.mode != new.mode or old.uid != new.uid or old.gid != new.gid:
            changes.append(Change(path, "permission", CHANGE_SEVERITIES["permission"], f"mode {oct(old.mode)} -> {oct(new.mode)}, uid {old.uid} -> {new.uid}, gid {old.gid} -> {new.gid}"))
        if old.kind == "file":
            if old.hash and new.hash and old.hash != new.hash:
                changes.append(Change(path, "modified", CHANGE_SEVERITIES["modified"], "Content hash changed"))
            elif old.hash is None and new.hash is None and (old.size != new.size or old.mtime_ns != new.mtime_ns):
                changes.append(Change(path, "metadata", CHANGE_SEVERITIES["metadata"], "Unhashed file size or modification time changed"))
            elif old.hash and new.hash and old.hash == new.hash and old.mtime_ns != new.mtime_ns:
                changes.append(Change(path, "metadata", CHANGE_SEVERITIES["metadata"], "Modification time changed but content hash is unchanged"))
    for path in current.keys() - baseline.keys():
        changes.append(Change(path, "added", CHANGE_SEVERITIES["added"], "New path not present in baseline"))
    return sorted(changes, key=lambda item: ({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(item.severity, 4), item.path))


def check_baseline(database: str | Path) -> CheckResult:
    db = BaselineDB(database)
    try:
        if not db.initialized():
            raise ValueError(f"No baseline found in {db.path}. Run init first.")
        baseline = db.load_entries()
        paths = db.get_meta("paths").splitlines()
        excludes = db.get_meta("excludes").splitlines()
        algorithm = db.get_meta("algorithm", "sha256")
        max_file_size = int(db.get_meta("max_file_size", str(100 * 1024 * 1024)))
        follow_symlinks = db.get_meta("follow_symlinks") == "1"
        current, errors = scan_paths(paths, excludes, algorithm=algorithm, max_file_size=max_file_size, follow_symlinks=follow_symlinks)
        changes = compare_entries(baseline, current)
        return CheckResult(_timestamp(), db.get_meta("created"), changes, errors, len(current), len(baseline))
    finally:
        db.close()


def update_baseline(database: str | Path) -> dict[str, Any]:
    db = BaselineDB(database)
    try:
        if not db.initialized():
            raise ValueError(f"No baseline found in {db.path}. Run init first.")
        paths = db.get_meta("paths").splitlines()
        excludes = db.get_meta("excludes").splitlines()
        algorithm = db.get_meta("algorithm", "sha256")
        max_file_size = int(db.get_meta("max_file_size", str(100 * 1024 * 1024)))
        follow_symlinks = db.get_meta("follow_symlinks") == "1"
        current, errors = scan_paths(paths, excludes, algorithm=algorithm, max_file_size=max_file_size, follow_symlinks=follow_symlinks)
        db.replace_entries(current.values())
        db.set_meta("updated", _timestamp())
        return {"database": str(db.path), "entries": len(current), "errors": errors, "updated": db.get_meta("updated")}
    finally:
        db.close()


def baseline_status(database: str | Path) -> dict[str, Any]:
    db = BaselineDB(database)
    try:
        return {
            "database": str(db.path),
            "initialized": db.initialized(),
            "created": db.get_meta("created"),
            "updated": db.get_meta("updated"),
            "paths": db.get_meta("paths").splitlines(),
            "algorithm": db.get_meta("algorithm"),
            "entries": db.count(),
        }
    finally:
        db.close()
