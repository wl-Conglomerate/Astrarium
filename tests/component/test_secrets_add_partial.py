"""Partial failure handling in `arium secrets recipients add`."""

from pathlib import Path

import pytest
import yaml

from astrarium.errors import ExitCode, ExternalToolError, PartialFailure
from tests.support.deployment import fixture_app, make_deployment
from tests.support.fake_sops import FakeSops


pytestmark = pytest.mark.component

OLD = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"

NEW = "age1pppppppppppppppppppppppppppppppppppppppppppppppppppppppppp"


class _FailingUpdatekeysSops(FakeSops):
    def __init__(self, fails_on: set[str]):
        super().__init__(recipients=[OLD])
        self.fails_on = fails_on

    def updatekeys(self, path: Path) -> None:
        if path.name in self.fails_on:
            raise ExternalToolError(f"sops updatekeys failed (exit 1): {path.name} could not be rewrapped")
        super().updatekeys(path)


def test_add_raises_partial_failure_when_updatekeys_fails_partway(tmp_path: Path) -> None:
    sops = _FailingUpdatekeysSops(fails_on={"mskA00.yaml"})
    root = make_deployment(tmp_path / "repo", sops)
    app = fixture_app(root, sops)

    with pytest.raises(PartialFailure) as excinfo:
        app.secrets.add_recipients([NEW])

    error = excinfo.value
    assert error.exit_code == ExitCode.PARTIAL
    assert yaml.safe_load((root / ".sops.yaml").read_text())["creation_rules"][0]["age"] == f"{OLD},{NEW}"
    assert "astrarium.sops.yaml" in error.message
    assert "mskA00.yaml" in error.message
    assert "nlA00.yaml" in error.message
    assert error.hint is not None
    assert "sops updatekeys -y" in error.hint
    assert "mskA00.yaml" in error.hint
    assert "nlA00.yaml" not in error.hint


def test_add_collects_all_failed_and_done_files_in_parallel(tmp_path: Path) -> None:
    sops = _FailingUpdatekeysSops(fails_on={"mskA00.yaml", "nlA00.yaml"})
    root = make_deployment(tmp_path / "repo", sops)
    app = fixture_app(root, sops)

    with pytest.raises(PartialFailure) as excinfo:
        app.secrets.add_recipients([NEW])

    error = excinfo.value
    assert error.exit_code == ExitCode.PARTIAL
    assert "astrarium.sops.yaml" in error.message
    assert "mskA00.yaml" in error.message
    assert "nlA00.yaml" in error.message
    assert error.hint is not None
    assert "mskA00.yaml" in error.hint
    assert "nlA00.yaml" in error.hint
    assert "astrarium.sops.yaml" not in error.hint
