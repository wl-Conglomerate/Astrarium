"""Console entry point: exit codes and global options."""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
import rich_click as click

from astrarium import __main__ as entry
from astrarium.app import AstrariumApp, cli
from astrarium.errors import Refused, UsageProblem


pytestmark = pytest.mark.component


@click.command("raise-refused")
@click.option("--json", "as_json", is_flag=True)
def raise_refused(as_json: bool) -> None:
    raise Refused("limit matched nothing", hint="check --limit")


@click.command("raise-usage")
@click.option("--json", "as_json", is_flag=True)
def raise_usage(as_json: bool) -> None:
    raise UsageProblem("bad flags")


@click.command("show-repo")
@click.pass_obj
def show_repo(app: AstrariumApp) -> None:
    click.echo(str(app.repo.root))


@click.command("return-seven")
def return_seven() -> int:
    return 7


@click.command("raise-key-error")
@click.option("--json", "as_json", is_flag=True)
def raise_key_error(as_json: bool) -> None:
    raise KeyError("nodes")


@pytest.fixture(autouse=True)
def probe_commands() -> Iterator[None]:
    cli.add_command(raise_refused)
    cli.add_command(raise_usage)
    cli.add_command(show_repo)
    cli.add_command(return_seven)
    cli.add_command(raise_key_error)
    yield
    cli.commands.pop("raise-refused")
    cli.commands.pop("raise-usage")
    cli.commands.pop("show-repo")
    cli.commands.pop("return-seven")
    cli.commands.pop("raise-key-error")


def _exit_code(argv: list[str]) -> int:
    with pytest.raises(SystemExit) as caught:
        entry.main(argv)
    return int(caught.value.code or 0)


def test_help_exits_zero():
    assert _exit_code(["--help"]) == 0


def test_astrarium_errors_map_to_their_exit_code(capsys):
    assert _exit_code(["raise-refused"]) == 4
    assert "limit matched nothing" in capsys.readouterr().err


def test_unknown_command_is_usage_error():
    assert _exit_code(["no-such-command"]) == 2


def test_repo_option_finds_deployment_root_from_subdirectory(tmp_path: Path, capsys):
    (tmp_path / "astrarium.yaml").write_text("deployment: {name: test}\nnodes: {}\n")
    nested = tmp_path / "secrets"
    nested.mkdir()
    assert (
        _exit_code(
            [
                "--repo",
                str(nested),
                "show-repo",
            ]
        )
        == 0
    )
    assert capsys.readouterr().out.strip() == str(tmp_path.resolve())


def test_missing_manifest_is_invalid(tmp_path: Path):
    assert (
        _exit_code(
            [
                "--repo",
                str(tmp_path),
                "show-repo",
            ]
        )
        == 2
    )


def test_command_return_value_is_not_used_as_exit_code():
    assert _exit_code(["return-seven"]) == 0


def test_unexpected_error_names_the_exception_type(capsys):
    assert _exit_code(["raise-key-error"]) == 1
    stderr = capsys.readouterr().err
    assert "KeyError" in stderr
    assert "nodes" in stderr


def test_unexpected_error_traceback_shown_only_when_verbose(capsys):
    assert _exit_code(["raise-key-error"]) == 1
    assert "Traceback" not in capsys.readouterr().err

    assert _exit_code(["--verbose", "raise-key-error"]) == 1
    assert "Traceback" in capsys.readouterr().err


def test_json_error_envelope_for_astrarium_and_click_and_unexpected_errors(capsys):
    assert _exit_code(["raise-refused", "--json"]) == 4
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out) == {
        "error": {
            "type": "Refused",
            "code": 4,
            "message": "limit matched nothing",
            "hint": "check --limit",
        }
    }

    assert _exit_code(["raise-usage", "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out) == {
        "error": {
            "type": "UsageProblem",
            "code": 2,
            "message": "bad flags",
            "hint": None,
        }
    }

    assert _exit_code(["no-such-command", "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["error"]["type"] == "NoSuchCommand"
    assert payload["error"]["code"] == 2
    assert payload["error"]["hint"] is None

    assert _exit_code(["raise-key-error", "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out) == {
        "error": {
            "type": "KeyError",
            "code": 1,
            "message": "'nodes'",
            "hint": None,
        }
    }


def test_json_after_double_dash_keeps_stderr_formatting(capsys):
    assert _exit_code(["raise-refused", "--", "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err != ""
