"""Fetch a repository for analysis.

The cloned code is read, never executed. Sensitive files are deleted from the working copy
before any other module sees it, so no later stage can leak them — not the analyzer, and not
the AI provider.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path

# Only https on known hosts. The strict pattern also prevents a URL beginning with `-` from
# being read by git as a command-line flag (e.g. `--upload-pack=...`).
REPO_URL = re.compile(
    r"^https://(github\.com|gitlab\.com|bitbucket\.org)/"
    r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+?(?:\.git)?/?$"
)

SENSITIVE_GLOBS = [
    "**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*keypair*.json",
    "**/id.json", "**/secrets*", "**/*secret*.json", "**/.npmrc", "**/.netrc",
    "**/credentials*", "**/*.p12", "**/*.pfx",
]

MAX_REPO_MB = 200
MAX_FILES = 20_000
CLONE_TIMEOUT_S = 120


class RepoError(RuntimeError):
    pass


@dataclass
class Checkout:
    path: Path
    url: str
    name: str
    commit: str | None = None
    ref: str | None = None
    excluded: list[str] = field(default_factory=list)
    file_count: int = 0
    _temp: bool = True

    def cleanup(self) -> None:
        if self._temp and self.path.exists():
            shutil.rmtree(self.path, ignore_errors=True)


def fetch(repo_url: str, samples_dir: Path | None = None) -> Checkout:
    """Clone `repo_url`, or open a bundled sample when given `sample:<name>`."""
    repo_url = repo_url.strip()

    if repo_url.startswith("sample:"):
        return _open_sample(repo_url, samples_dir)

    if not REPO_URL.match(repo_url):
        raise RepoError(
            "Only https URLs on github.com, gitlab.com or bitbucket.org are supported, "
            "in the form https://host/owner/repo"
        )

    dest = Path(tempfile.mkdtemp(prefix="threatforge-")) / "repo"
    try:
        # No shell, no submodules, no hooks, shallow. Nothing from the repo is executed.
        proc = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "clone", "--depth", "1",
             "--no-tags", "--single-branch", "--", repo_url, str(dest)],
            capture_output=True, text=True, timeout=CLONE_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        shutil.rmtree(dest.parent, ignore_errors=True)
        raise RepoError(f"clone timed out after {CLONE_TIMEOUT_S}s") from exc
    if proc.returncode != 0:
        shutil.rmtree(dest.parent, ignore_errors=True)
        raise RepoError(f"git clone failed: {proc.stderr.strip()[:400]}")

    checkout = Checkout(
        path=dest,
        url=repo_url,
        name=repo_url.rstrip("/").removesuffix(".git").rsplit("/", 1)[-1],
        commit=_rev(dest),
        ref=_branch(dest),
    )
    _harden(checkout)
    return checkout


def _open_sample(repo_url: str, samples_dir: Path | None) -> Checkout:
    name = repo_url.removeprefix("sample:")
    if not samples_dir:
        raise RepoError("samples directory is not configured")
    # Resolve and confine: a name like `../../etc` must not escape the samples directory.
    target = (samples_dir / name).resolve()
    if not target.is_dir() or samples_dir.resolve() not in target.parents:
        raise RepoError(f"unknown sample: {name}")
    checkout = Checkout(path=target, url=repo_url, name=name, _temp=False)
    _harden(checkout, delete=False)
    return checkout


def _harden(checkout: Checkout, delete: bool = True) -> None:
    """Remove sensitive files and enforce size limits. Raises if the repo is too large."""
    root = checkout.path
    size = 0
    count = 0
    for p in root.rglob("*"):
        if p.is_symlink() or not p.is_file():
            continue
        if ".git/" in p.as_posix():
            continue
        count += 1
        size += p.stat().st_size
        if count > MAX_FILES:
            raise RepoError(f"repository has more than {MAX_FILES} files")
        if size > MAX_REPO_MB * 1024 * 1024:
            raise RepoError(f"repository exceeds {MAX_REPO_MB} MB")
    checkout.file_count = count

    for pattern in SENSITIVE_GLOBS:
        for p in root.glob(pattern):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            checkout.excluded.append(rel)
            if delete:
                p.unlink(missing_ok=True)
    # A symlink could point outside the checkout; drop them rather than follow them.
    for p in root.rglob("*"):
        if p.is_symlink():
            checkout.excluded.append(p.relative_to(root).as_posix() + " (symlink)")
            if delete:
                p.unlink(missing_ok=True)


def _rev(path: Path) -> str | None:
    return _git(path, "rev-parse", "HEAD")


def _branch(path: Path) -> str | None:
    return _git(path, "rev-parse", "--abbrev-ref", "HEAD")


def _git(path: Path, *args: str) -> str | None:
    out = subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True)
    return out.stdout.strip() or None if out.returncode == 0 else None


def new_id() -> str:
    return uuid.uuid4().hex[:12]
