"""Probe script under real bash and masked warning output."""

import asyncio
import logging
import platform
import subprocess

import pytest

from astrarium.components.rollout.outcomes import Outcome, Status
from astrarium.components.rollout.probe import PROBE_COMMAND, parse_probe, probe
from astrarium.components.rollout.transport import CommandResult
from astrarium.components.secrets.masking import MASK, ValueMasker


pytestmark = pytest.mark.component


def test_probe_script_reports_arch_and_recorded_commit(tmp_path) -> None:
    (tmp_path / ".astrarium").mkdir()
    (tmp_path / ".astrarium" / "state").write_text(f"commit={'c' * 40}\nrun=r1\n")
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}

    out = subprocess.run(
        ["bash", "-s"],
        input=PROBE_COMMAND,
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    live = parse_probe(out.stdout)

    assert live.arch == platform.machine()
    assert live.recorded_commit == "c" * 40


class _FailingProbeTransport:
    def __init__(self, stderr: str) -> None:
        self.stderr = stderr

    async def run(self, node_id, command, *, stdin=None, timeout=None) -> CommandResult:
        return CommandResult(1, "", self.stderr)

    async def upload(self, node_id, files, remote_dir) -> CommandResult:
        raise AssertionError("probe never uploads")


def test_probe_masks_secret_in_warning_log(caplog: pytest.LogCaptureFixture) -> None:
    secret = "probe-secret-token-value"
    masker = ValueMasker()
    masker.add(secret)
    with caplog.at_level(logging.WARNING, logger="astrarium.components.rollout.probe"):
        outcome = asyncio.run(probe(_FailingProbeTransport(f"boom: {secret}"), "nlA00", masker=masker))

    assert outcome == Outcome(Status.FAILED, "probe exit 1")
    assert secret not in caplog.text
    assert MASK in caplog.text
