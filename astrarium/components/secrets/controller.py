"""Recipient changes: .sops.yaml edit, rotation then updatekeys on removal."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from astrarium.components.secrets.recipients import SopsConfig, normalize_recipient, recipient_identity
from astrarium.components.secrets.sops import Sops
from astrarium.core import BaseController
from astrarium.errors import ExternalToolError, PartialFailure, Refused, UsageProblem
from astrarium.parallel import run_pool


if TYPE_CHECKING:
    from astrarium.app import AstrariumApp

ROTATE_REMINDER = "git history keeps old ciphertext: rotate credentials held in encrypted secrets separately"

YAML_SUFFIXES = frozenset({".yaml", ".yml"})

PLACEHOLDER_NAME = ".gitkeep"


def is_encrypted(path: Path) -> bool:
    return path.suffix in YAML_SUFFIXES and Sops.has_metadata(path)


def _paths(paths: list[Path]) -> str:
    return ", ".join(str(path) for path in paths) if paths else "none"


def secret_files(secrets_dir: Path) -> list[Path]:
    """Every regular file under `secrets_dir` except `.gitkeep` placeholders, sorted."""

    if not secrets_dir.is_dir():
        return []
    return sorted(path for path in secrets_dir.rglob("*") if path.is_file() and path.name != PLACEHOLDER_NAME)


def _read_encrypted(path: Path) -> list[str] | None:
    """Recipients list when `path` is sops-encrypted YAML, else None."""

    if path.suffix not in YAML_SUFFIXES:
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (
        OSError,
        UnicodeDecodeError,
        yaml.YAMLError,
    ):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("sops"), dict):
        return None
    return Sops.recipients_from_data(data)


def _unknown_recipients(
    recipients: list[str],
    before: list[str],
    file_recipients: Iterable[list[str]],
) -> list[str]:
    """Identities of `recipients` missing from both `before` (.sops.yaml) and every file's own sops metadata."""

    known = {recipient_identity(recipient) for recipient in before}
    for entries in file_recipients:
        known |= {recipient_identity(recipient) for recipient in entries}
    requested = {recipient_identity(normalize_recipient(value)) for value in recipients}
    return sorted(requested - known)


@dataclass(frozen=True)
class RecipientChange:
    recipients: list[str]
    updated: list[Path]
    rotated: list[Path]


class SecretsController(BaseController["AstrariumApp"]):
    """sops recipients of every file under secrets/."""

    def _scan_encrypted(self) -> list[tuple[Path, list[str]]]:
        repo = self.app.repo
        files = secret_files(repo.secrets_dir)
        scanned: list[tuple[Path, list[str]]] = []
        plain: list[str] = []
        for path in files:
            recipients = _read_encrypted(path)
            if recipients is None:
                plain.append(str(path.relative_to(repo.root)))
            else:
                scanned.append((path, recipients))
        if plain:
            raise Refused(
                f"not sops-encrypted YAML: {', '.join(plain)}",
                hint="every file under secrets/ must be .yaml/.yml encrypted with sops: encrypt or move it",
            )
        return scanned

    def encrypted_files(self) -> list[Path]:
        """Every file under secrets/ (placeholders aside), Refused (exit 4) unless each is sops-encrypted YAML."""

        return [path for path, _ in self._scan_encrypted()]

    def _apply_files(
        self,
        files: list[Path],
        result: list[str],
        action: Callable[[Path], None],
        recovery: Callable[[Path], str],
    ) -> None:
        def one(path: Path) -> tuple[Path, ExternalToolError | None]:
            try:
                action(path)
            except ExternalToolError as e:
                return (path, e)
            return (path, None)

        outcomes = run_pool(one, files)
        done = [path for path, error in outcomes if error is None]
        failed = [(path, error) for path, error in outcomes if error is not None]
        if not failed:
            return
        failed_paths = [path for path, _ in failed]
        details = "; ".join(f"{path}: {error.message}" for path, error in failed)
        raise PartialFailure(
            f".sops.yaml recipients already changed to {result}, but sops failed on {details} "
            f"(done: {_paths(done)}; failed: {_paths(failed_paths)})",
            hint="finish failed files by hand: " + "; ".join(recovery(file) for file in failed_paths),
        ) from failed[0][1]

    def add_recipients(self, recipients: list[str]) -> RecipientChange:
        """Add recipients to .sops.yaml, then `sops updatekeys` every file."""

        config = SopsConfig(self.app.repo.sops_config)
        result = config.update(add=recipients)
        files = self.encrypted_files()
        config.save()
        self._apply_files(
            files,
            result,
            self.app.sops.updatekeys,
            lambda file: f"sops updatekeys -y {file}",
        )
        return RecipientChange(
            recipients=result,
            updated=files,
            rotated=[],
        )

    def remove_recipients(self, recipients: list[str]) -> RecipientChange:
        """Remove recipients, then run `sops rotate -i` and `sops updatekeys` on every file.

        Refuses recipients absent from both .sops.yaml and every file's sops metadata.
        Rotate precedes updatekeys per file so mid-run failure leaves old recipient in metadata for rerun.
        Saves .sops.yaml before running pool, any file failure raises PartialFailure naming done and failed files.
        """

        config = SopsConfig(self.app.repo.sops_config)
        before = config.recipients()
        scanned = self._scan_encrypted()
        files = [path for path, _ in scanned]
        unknown = _unknown_recipients(
            recipients,
            before,
            (entries for _, entries in scanned),
        )
        if unknown:
            raise UsageProblem(f"not a recipient in .sops.yaml or any file: {', '.join(unknown)}")
        result = config.update(remove=recipients, missing_ok=True)
        if result != before:
            config.save()

        def rotate_and_update(path: Path) -> None:
            self.app.sops.rotate(path)
            self.app.sops.updatekeys(path)

        self._apply_files(
            files,
            result,
            rotate_and_update,
            lambda file: f"sops rotate -i {file} && sops updatekeys -y {file}",
        )
        return RecipientChange(
            recipients=result,
            updated=files,
            rotated=files,
        )
