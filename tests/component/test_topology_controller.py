"""Build pipeline: prepare, key checks, builds."""

import json
from pathlib import Path

import pytest
import yaml

from astrarium import __main__ as entry
from astrarium.app import AstrariumApp
from astrarium.errors import InvalidManifest, Refused, UsageProblem
from astrarium.runtime import RuntimeDir
from tests.support.deployment import NAMESPACE, TELEMT_SECRET, fixture_app, generate_keys, make_deployment
from tests.support.fake_sops import FakeSops


pytestmark = pytest.mark.component


def test_prepare_derives_nodes_injects_namespace_and_seeds_masker(tmp_path: Path):
    root = make_deployment(tmp_path / "repo")
    app = fixture_app(root)
    with RuntimeDir() as runtime:
        ctx = app.topology.prepare(runtime, need_keys=True)
        assert set(ctx.nodes) == {
            "nlA00",
            "mskA00",
            "mskP00",
            "edge",
        }
        assert set(ctx.hexrift) == {"nlA00", "mskA00"}
        assert NAMESPACE in ctx.topology.read_text()
        assert runtime.path in ctx.topology.parents
        assert ctx.keys_dir is not None and sorted(p.name for p in ctx.keys_dir.iterdir()) == [
            "mskA00.yaml",
            "nlA00.yaml",
        ]
        private_key = yaml.safe_load((ctx.keys_dir / "nlA00.yaml").read_text())["reality_private_key"]
        masked = ctx.masker.mask(f"{NAMESPACE} {TELEMT_SECRET} {private_key}")
        assert not {
            NAMESPACE,
            TELEMT_SECRET,
            private_key,
        } & set(masked.split())


def test_prepare_registers_masks_with_github_actions_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    root = make_deployment(tmp_path / "repo")
    app = fixture_app(root)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with RuntimeDir() as runtime:
        ctx = app.topology.prepare(runtime, need_keys=True)
        assert ctx.keys_dir is not None
        private_key = yaml.safe_load((ctx.keys_dir / "nlA00.yaml").read_text())["reality_private_key"]
    lines = capsys.readouterr().err.splitlines()
    assert lines and all(line.startswith("::add-mask::") for line in lines)
    assert {
        f"::add-mask::{value}"
        for value in (
            NAMESPACE,
            TELEMT_SECRET,
            private_key,
        )
    } <= set(lines)
    monkeypatch.delenv("GITHUB_ACTIONS")
    with RuntimeDir() as runtime:
        app.topology.prepare(runtime, need_keys=True)
    assert capsys.readouterr().err == ""


def test_build_json_command_keeps_stdout_pure_json_with_masks_on_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
):
    root = make_deployment(tmp_path / "repo")
    original_init = AstrariumApp.__init__

    def with_fake_sops(self: AstrariumApp, repo_path: Path | None = None) -> None:
        original_init(self, repo_path)
        self.sops = FakeSops()

    monkeypatch.setattr(
        AstrariumApp,
        "__init__",
        with_fake_sops,
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")

    with pytest.raises(SystemExit) as caught:
        entry.main(
            [
                "--repo",
                str(root),
                "fleet",
                "build",
                "--out",
                str(tmp_path / "rendered"),
                "--json",
            ]
        )
    assert caught.value.code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["nodes"]
    assert [line for line in captured.err.splitlines() if line.startswith("::add-mask::")]

    monkeypatch.delenv("GITHUB_ACTIONS")
    with pytest.raises(SystemExit) as caught:
        entry.main(
            [
                "--repo",
                str(root),
                "fleet",
                "build",
                "--out",
                str(tmp_path / "rendered2"),
                "--json",
            ]
        )
    assert caught.value.code == 0
    captured = capsys.readouterr()
    json.loads(captured.out)
    assert not [line for line in captured.err.splitlines() if line.startswith("::add-mask::")]


def test_prepare_refuses_manifest_topology_mismatch(tmp_path: Path):
    root = make_deployment(tmp_path / "repo", keys=False)
    manifest = root / "astrarium.yaml"
    manifest.write_text(manifest.read_text().replace("  mskA00:\n    role: hub", "  mskA00:\n    role: exit"))
    with RuntimeDir() as runtime, pytest.raises(InvalidManifest):
        fixture_app(root).topology.prepare(runtime, need_keys=False)


def test_prepare_refuses_ip_only_manifest(tmp_path: Path):
    root = make_deployment(tmp_path / "repo", keys=False)
    manifest = root / "astrarium.yaml"
    manifest.write_text(manifest.read_text().replace("  domain: example.net\n", ""))
    with RuntimeDir() as runtime, pytest.raises(Refused):
        fixture_app(root).topology.prepare(runtime, need_keys=False)


def test_hub_build_requires_every_exit_key(tmp_path: Path):
    root = make_deployment(tmp_path / "repo", keys=False)
    app = fixture_app(root)
    generate_keys(
        root,
        app.sops,
        ["mskA00"],
    )
    with RuntimeDir() as runtime:
        ctx = app.topology.prepare(runtime, need_keys=True)
        with pytest.raises(Refused) as caught:
            app.topology.build(
                ctx,
                ["mskA00"],
                runtime.sub("out"),
            )
        assert "nlA00" in caught.value.message


def _add_portal(root: Path, portal_id: str = "home") -> None:
    topology = root / "topology.yaml"
    topology.write_text(
        topology.read_text()
        + "\nportals:\n"
        + f"  - id: {portal_id}\n"
        + "    users: [alice]\n"
        + "    routes:\n"
        + "      domains: ['domain:lan.internal']\n"
    )


def test_build_out_writes_private_files_outside_repo(tmp_path: Path):
    root = make_deployment(tmp_path / "repo")
    out = tmp_path / "rendered"
    result = fixture_app(root).topology.build_out("@hub,mskP00", out)
    assert set(result.nodes) == {"mskA00"}
    assert set(result.skipped) == {"mskP00"}
    assert result.portals == {}
    assert out.stat().st_mode & 0o777 == 0o700
    config = out / "mskA00" / "config.json"
    assert json.loads(config.read_text())["inbounds"]
    assert config.stat().st_mode & 0o777 == 0o600


def test_build_out_refuses_directory_inside_repo(tmp_path: Path):
    root = make_deployment(tmp_path / "repo")
    with pytest.raises(UsageProblem):
        fixture_app(root).topology.build_out(None, root / "build")


def test_limit_entry_matching_nothing_is_refused(tmp_path: Path):
    root = make_deployment(tmp_path / "repo")
    with pytest.raises(Refused):
        fixture_app(root).topology.build_out("nlA00,deA00", tmp_path / "out")


def test_prepare_allows_manifest_only_hub_exit_node(tmp_path: Path):
    root = make_deployment(tmp_path / "repo", keys=False)
    manifest = root / "astrarium.yaml"
    manifest.write_text(manifest.read_text() + "  jpA00:\n    role: exit\n    ipv4: 203.0.113.40\n")
    with RuntimeDir() as runtime:
        ctx = fixture_app(root).topology.prepare(runtime, need_keys=False)
        assert "jpA00" not in ctx.hexrift
        assert ctx.nodes["jpA00"].is_hexrift is False
        assert ctx.nodes["jpA00"].region == "jp"


def test_build_out_portals_only_and_with_limit(tmp_path: Path):
    root = make_deployment(tmp_path / "repo")
    _add_portal(root)
    app = fixture_app(root)

    out_portals = tmp_path / "portals-only"
    only = app.topology.build_out(
        None,
        out_portals,
        portals=("home",),
        fp="firefox",
    )
    assert only.nodes == {}
    assert set(only.portals) == {"home"}
    config_path = out_portals / "portals" / "home" / "config.json"
    assert only.portals["home"] == config_path
    assert (out_portals / "portals").stat().st_mode & 0o777 == 0o700
    assert config_path.parent.stat().st_mode & 0o777 == 0o700
    assert config_path.stat().st_mode & 0o777 == 0o600
    data = json.loads(config_path.read_text())
    assert data["outbounds"][0]["streamSettings"]["realitySettings"]["fingerprint"] == "firefox"

    out_all = tmp_path / "all-portals"
    all_result = app.topology.build_out(None, out_all, all_portals=True)
    assert all_result.nodes == {}
    assert set(all_result.portals) == {"home"}

    out_both = tmp_path / "both"
    both = app.topology.build_out("@hub", out_both, portals=("home",))
    assert set(both.nodes) == {"mskA00"}
    assert set(both.portals) == {"home"}


def test_build_out_portal_validation(tmp_path: Path):
    root = make_deployment(tmp_path / "repo")
    app = fixture_app(root)
    with pytest.raises(UsageProblem):
        app.topology.build_out(None, tmp_path / "out-fp", fp="firefox")
    with pytest.raises(UsageProblem) as caught_empty:
        app.topology.build_out(None, tmp_path / "out-all", all_portals=True)
    assert "no portals" in caught_empty.value.message
    with pytest.raises(UsageProblem) as caught_none:
        app.topology.build_out(None, tmp_path / "out-unknown-none", portals=("home",))
    assert "home" in caught_none.value.message
    assert caught_none.value.hint is not None and "no portals" in caught_none.value.hint

    _add_portal(root)
    with pytest.raises(UsageProblem) as caught_unknown:
        app.topology.build_out(None, tmp_path / "out-unknown", portals=("missing",))
    assert "missing" in caught_unknown.value.message
    assert caught_unknown.value.hint is not None and "home" in caught_unknown.value.hint


def test_build_out_portal_requires_hub_keys_not_exit_keys(tmp_path: Path):
    root_hub_only = make_deployment(tmp_path / "repo-hub", keys=False)
    _add_portal(root_hub_only)
    app_hub_only = fixture_app(root_hub_only)
    generate_keys(root_hub_only, app_hub_only.sops, ["mskA00"])
    result = app_hub_only.topology.build_out(None, tmp_path / "out-hub", portals=("home",))
    assert set(result.portals) == {"home"}

    root_exit_only = make_deployment(tmp_path / "repo-exit", keys=False)
    _add_portal(root_exit_only)
    app_exit_only = fixture_app(root_exit_only)
    generate_keys(root_exit_only, app_exit_only.sops, ["nlA00"])
    with pytest.raises(Refused) as caught:
        app_exit_only.topology.build_out(None, tmp_path / "out-exit", portals=("home",))
    assert "mskA00" in caught.value.message


def test_build_portals_json_cli_masks_portal_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
):
    root = make_deployment(tmp_path / "repo")
    _add_portal(root)
    original_init = AstrariumApp.__init__

    def with_fake_sops(self: AstrariumApp, repo_path: Path | None = None) -> None:
        original_init(self, repo_path)
        self.sops = FakeSops()

    monkeypatch.setattr(AstrariumApp, "__init__", with_fake_sops)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    out = tmp_path / "rendered"
    with pytest.raises(SystemExit) as caught:
        entry.main(
            [
                "--repo",
                str(root),
                "fleet",
                "build",
                "--portals",
                "--out",
                str(out),
                "--json",
            ]
        )
    assert caught.value.code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["nodes"] == {}
    assert set(payload["portals"]) == {"home"}
    config = json.loads(Path(payload["portals"]["home"]).read_text())
    reality = config["outbounds"][0]["streamSettings"]["realitySettings"]
    masks = set(captured.err.splitlines())
    assert f"::add-mask::{reality['publicKey']}" in masks
    assert f"::add-mask::{reality['shortId']}" in masks


def test_hexrift_gen_portal_runs_outside_repo_and_refuses_inside_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    root = make_deployment(tmp_path / "repo")
    _add_portal(root)
    app = fixture_app(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.chdir(outside)
    assert app.topology.hexrift(["gen-portal", "home", "--out-dir", "portals-out"]) == 0
    assert (outside / "portals-out" / "home" / "config.json").is_file()
    with pytest.raises(UsageProblem):
        app.topology.hexrift(["gen-portal", "home", "--out-dir", str(root / "portals")])
    monkeypatch.chdir(root)
    with pytest.raises(UsageProblem):
        app.topology.hexrift(["gen-portal", "home"])
    assert app.topology.hexrift(["gen-portal", "--help"]) == 0


def test_hexrift_passthrough_runs_read_commands_only(tmp_path: Path):
    root = make_deployment(tmp_path / "repo")
    app = fixture_app(root)
    assert app.topology.hexrift(["validate"]) == 0
    with pytest.raises(UsageProblem):
        app.topology.hexrift(
            [
                "gen-keys",
                "--all",
                "--force",
            ]
        )


@pytest.mark.parametrize("args", [[], ["--help"], ["-h"]])
def test_hexrift_help_and_empty_args_exit_zero(tmp_path: Path, capsys, args: list[str]):
    root = make_deployment(tmp_path / "repo")
    app = fixture_app(root)
    assert app.topology.hexrift(args) == 0
    output = capsys.readouterr().out
    for name in ("derive", "gen-portal", "share", "show", "validate"):
        assert name in output


def test_hexrift_scrubs_sensitive_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import subprocess
    from types import SimpleNamespace

    from astrarium.components.topology import controller

    root = make_deployment(tmp_path / "repo")
    app = fixture_app(root)
    monkeypatch.setenv("SOPS_AGE_KEY", "AGE-SECRET-KEY-TEST")
    monkeypatch.setenv("UV_INDEX_PHOTON_PASSWORD", "photon-secret")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp-secret")
    seen_env: dict[str, str] = {}

    def fake_run(argv, *, cwd, env, check):
        seen_env.update(env)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert app.topology.hexrift(["validate"]) == 0
    assert "SOPS_AGE_KEY" not in seen_env
    assert "UV_INDEX_PHOTON_PASSWORD" not in seen_env
    assert "GITHUB_TOKEN" not in seen_env
    assert set(seen_env) <= controller.HEXRIFT_ENV | {k for k in seen_env if k.startswith("LC_")}


def test_hexrift_gen_portal_enforces_0700_and_handles_out_dir_forms(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    root = make_deployment(tmp_path / "repo")
    _add_portal(root)
    app = fixture_app(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.chdir(outside)

    long_dir = outside / "portals-long"
    assert app.topology.hexrift(["gen-portal", "home", f"--out-dir={long_dir}"]) == 0
    assert long_dir.stat().st_mode & 0o777 == 0o700

    existing = outside / "portals-existing"
    existing.mkdir(mode=0o755)
    existing.chmod(0o755)
    assert app.topology.hexrift(["gen-portal", "home", "--out-dir", str(existing)]) == 0
    assert existing.stat().st_mode & 0o777 == 0o700

    with pytest.raises(UsageProblem):
        app.topology.hexrift(["gen-portal", "home", "-o", str(root / "portals")])
