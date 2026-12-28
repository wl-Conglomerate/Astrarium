"""Git access to base revision for `check`."""

from __future__ import annotations

import io
import logging
import os
from pathlib import Path

from astrarium.components.versions.changes import resolve_commit
from astrarium.errors import ExternalToolError, Refused, UsageProblem
from astrarium.repo import git_run


LOG = logging.getLogger(__name__)

REVISION_PATHS = (
    "astrarium.yaml",
    "topology.yaml",
    "uv.lock",
    ".sops.yaml",
    "secrets",
)
"""Paths materialized for base builds and secrets report."""

CODE_PATHS = ("runes", ".github")
"""Paths whose raw diff goes into report."""


def code_diff(root: Path, sha: str) -> str:
    return git_run(
        root,
        "diff",
        "--no-color",
        sha,
        "--",
        *CODE_PATHS,
        text=False,
    ).stdout.decode(errors="replace")


def resolve_base(root: Path, ref: str) -> str:
    """Merge-base sha of `ref` and HEAD, so commits only on base never show as reverted.

    UsageProblem, not resolve_commit's Refused: unresolvable --base is bad command
    argument here, not safety refusal.
    """

    try:
        commit = resolve_commit(root, ref)
    except Refused as e:
        raise UsageProblem(e.message, hint=e.hint) from e
    proc = git_run(
        root,
        "merge-base",
        commit,
        "HEAD",
        check=False,
    )
    if proc.returncode != 0:
        if proc.stderr.strip():
            LOG.warning(
                f"git merge-base {commit[:12]} HEAD: {proc.stderr.strip()}",
            )
        raise UsageProblem(f"{ref} and HEAD share no history in this clone", hint="CI checkouts need fetch-depth: 0")
    return proc.stdout.strip()


def head_label(root: Path) -> str:
    """Short HEAD sha, `+dirty` when tracked files differ from it."""

    sha = git_run(
        root,
        "rev-parse",
        "--short=12",
        "HEAD",
        text=True,
    ).stdout.strip()
    dirty = git_run(
        root,
        "status",
        "--porcelain",
        "--untracked-files=no",
        text=True,
    ).stdout.strip()
    return f"{sha}+dirty" if dirty else sha


def _blobs(root: Path, sha: str, paths: tuple[str, ...]) -> dict[str, str]:
    # ls-tree filters and names relative to cwd: works for root nested inside bigger worktree
    found: dict[str, str] = {}
    for entry in git_run(
        root,
        "ls-tree",
        "-r",
        "-z",
        sha,
        "--",
        *paths,
        text=False,
    ).stdout.split(b"\0"):
        meta, _, name = entry.partition(b"\t")
        fields = meta.split()
        if len(fields) == 3 and fields[1] == b"blob":
            found[os.fsdecode(name)] = fields[2].decode()
    return found


def materialize_revision(root: Path, sha: str, dest: Path) -> Path:
    """Write REVISION_PATHS files of commit `sha` under `dest` byte for byte, absent paths skipped.

    Batched via one `git ls-tree` and one `git cat-file --batch`.
    """

    dest.mkdir(parents=True, exist_ok=True)
    blobs = _blobs(
        root,
        sha,
        REVISION_PATHS,
    )
    order = sorted(blobs.items())
    if not order:
        return dest
    stdout = git_run(
        root,
        "cat-file",
        "--batch",
        text=False,
        input="".join(f"{blob}\n" for _, blob in order).encode(),
    ).stdout
    stream = io.BytesIO(stdout)
    for rel, blob in order:
        header = stream.readline().split()
        if len(header) != 3 or header[1] != b"blob":
            raise ExternalToolError(f"git cat-file --batch returned bad header for {rel} ({blob})")
        try:
            size = int(header[2])
        except ValueError as e:
            raise ExternalToolError(f"git cat-file --batch returned bad size for {rel} ({blob})") from e
        if size < 0:
            raise ExternalToolError(f"git cat-file --batch returned bad size for {rel} ({blob})")
        content = stream.read(size)
        if len(content) != size:
            raise ExternalToolError(f"git cat-file --batch returned truncated content for {rel} ({blob})")
        stream.read(1)  # trailing newline after blob content
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return dest
