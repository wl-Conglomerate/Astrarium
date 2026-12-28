"""Isolated `uv` subprocess helpers for tool stack pins and `repo init` locking."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path

from packaging.version import InvalidVersion, Version

from astrarium.components.versions.registry import lock_versions
from astrarium.errors import ExternalToolError, UsageProblem


PIN_TEXT = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]*$")
"""Release pins and tool stack versions: one token, never specifier list or option."""

UV_DROPPED_ENV = frozenset(
    {
        "UV_CONFIG_FILE",
        "UV_CONSTRAINT",
        "UV_DEFAULT_INDEX",
        "UV_EXCLUDE_NEWER",
        "UV_EXTRA_INDEX_URL",
        "UV_FIND_LINKS",
        "UV_FORK_STRATEGY",
        "UV_FROZEN",
        "UV_INDEX",
        "UV_INDEX_STRATEGY",
        "UV_INDEX_URL",
        "UV_KEYRING_PROVIDER",
        "UV_LOCKED",
        "UV_NO_CONFIG",
        "UV_NO_SOURCES",
        "UV_NO_SOURCES_PACKAGE",
        "UV_OFFLINE",
        "UV_PRERELEASE",
        "UV_PROJECT",
        "UV_RESOLUTION",
        "UV_WORKING_DIR",
    }
)
"""Operator env settings that change resolution, lock handling or target project of `uv add` and `uv lock`.

Index credentials (`UV_INDEX_<NAME>_USERNAME`, `UV_INDEX_<NAME>_PASSWORD`) and cache settings pass through.
"""


def uv_env(environ: Mapping[str, str], config_dir: Path) -> dict[str, str]:
    """Env for `uv` subprocess with resolution overrides stripped and XDG config pointed at config_dir.

    Project `[tool.uv]` and /etc/uv/uv.toml remain active.
    """

    env = {key: value for key, value in environ.items() if key not in UV_DROPPED_ENV}
    env["XDG_CONFIG_HOME"] = str(config_dir)
    env["XDG_CONFIG_DIRS"] = str(config_dir)
    return env


def find_uv() -> str:
    """uv running this project (`UV`, exported by `uv run`), else uv on PATH."""

    found = os.environ.get("UV", "") or shutil.which("uv")
    if not found:
        raise ExternalToolError("uv not found", hint="run astrarium through `uv run arium ...`")
    return found


def run_uv(uv: str, args: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run `uv <args>` isolated from operator uv.toml and resolution env (/etc/uv/uv.toml remains active)."""

    with tempfile.TemporaryDirectory(prefix="astrarium-uv-config-") as config_dir:
        return subprocess.run(  # noqa: S603
            [uv, *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
            env=uv_env(os.environ, Path(config_dir)),
        )


def uv_add(uv: str, project: Path, package: str, version: str) -> None:
    """`uv add --no-sync <package>==<version>`: rewrites pyproject.toml and uv.lock, leaves running venv alone.

    Operator uv.toml (XDG locations) and resolution env settings never reach uv, root-owned /etc/uv/uv.toml does.
    """

    if not PIN_TEXT.fullmatch(version):
        raise UsageProblem(f"invalid version {version!r} for {package}")
    result = run_uv(
        uv,
        [
            "add",
            "--no-sync",
            f"{package}=={version}",
        ],
        project,
    )
    if result.returncode != 0:
        tail = " | ".join(result.stderr.strip().splitlines()[-3:])
        raise ExternalToolError(
            f"uv add {package}=={version} failed (exit {result.returncode})", hint=tail if tail else None
        )


def check_lock_bump(before: str, after: str, package: str, version: Version) -> str:
    """Package version in uv.lock text after `uv add`, ExternalToolError unless it is version with [options] kept."""

    try:
        old, new = tomllib.loads(before), tomllib.loads(after)
    except tomllib.TOMLDecodeError as e:
        raise ExternalToolError(f"uv.lock is not valid TOML after uv add: {e}") from None
    pinned = lock_versions(after).get(package, "")
    try:
        matches = Version(pinned) == version
    except InvalidVersion:
        matches = False
    if not matches:
        raise ExternalToolError(f"uv.lock pins {package} {pinned!r} after uv add, expected {version}")
    if new.get("options", {}) != old.get("options", {}):
        raise ExternalToolError(
            "uv add changed uv.lock [options]", hint="keep resolver settings in pyproject.toml [tool.uv]"
        )
    return pinned
