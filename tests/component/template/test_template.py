"""Copier template renders loadable deployment skeleton."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml

from astrarium.components.check.throwaway import random_namespace
from astrarium.components.manifest.models import Manifest
from astrarium.components.topology.bridge import (
    NAMESPACE_PLACEHOLDER,
    hexrift_nodes,
    materialize_topology,
    open_hexrift,
)
from astrarium.components.versions.registry import TOOL_STACK
from tests.support.template import AGE_RECIPIENT, SSH_RECIPIENT, render


pytestmark = pytest.mark.component


def test_skeleton_loads_with_astrarium_and_hexrift(tmp_path: Path) -> None:
    out = render(tmp_path, jump="edge")

    manifest = Manifest.model_validate(yaml.safe_load((out / "astrarium.yaml").read_text()))
    topology = yaml.safe_load((out / "topology.yaml").read_text())
    app = open_hexrift(
        materialize_topology(
            out / "topology.yaml",
            tmp_path / "materialized.yaml",
            random_namespace(),
        )
    )

    assert manifest.deployment.name == "test"
    assert manifest.control.jump == "edge"
    assert topology["global"]["namespace"] == NAMESPACE_PLACEHOLDER
    assert topology["global"]["aphelion_domain"] == f"{manifest.deployment.names['exit']}.{manifest.deployment.domain}"
    assert hexrift_nodes(app) == {}
    assert ".astrarium/" in (out / ".gitignore").read_text().splitlines()
    assert not (out / "secrets" / "astrarium.sops.yaml").exists()


def test_pyproject_pins_tool_stack_from_photon_only(tmp_path: Path) -> None:
    plain = tomllib.loads((render(tmp_path / "plain") / "pyproject.toml").read_text())
    dns = tomllib.loads((render(tmp_path / "dns", has_dns=True) / "pyproject.toml").read_text())

    assert set(plain["project"]["dependencies"]) == {
        "astrarium==0.1.0",
        "hexrift==0.13.0",
        "nullforge==0.4.0",
    }
    assert "manticora==1.0.0" in dns["project"]["dependencies"]
    assert plain["tool"]["uv"]["package"] is False
    assert plain["tool"]["uv"]["index"] == [
        {
            "name": "photon",
            "url": "https://photon.example.net/simple/",
            "explicit": True,
        }
    ]
    assert plain["tool"]["uv"]["sources"] == {name: {"index": "photon"} for name in TOOL_STACK if name != "manticora"}
    assert dns["tool"]["uv"]["sources"] == {name: {"index": "photon"} for name in TOOL_STACK}


def test_sops_rule_covers_every_secret_file_and_lists_recipients(tmp_path: Path) -> None:
    quoted = f"""{SSH_RECIPIENT} "work" 'laptop' C:\\keys"""
    out = render(tmp_path, age_recipients=f"{AGE_RECIPIENT}\n{quoted}")
    rules = yaml.safe_load((out / ".sops.yaml").read_text())["creation_rules"]

    pattern = re.compile(rules[0]["path_regex"])
    assert len(rules) == 1
    assert pattern.search("secrets/keys/nlA00.yaml")
    assert pattern.search("/home/op/deployment/secrets/astrarium.sops.yaml")
    assert not pattern.search("topology.yaml")
    assert set(rules[0]["age"].split(",")) == {AGE_RECIPIENT, quoted}


@pytest.mark.parametrize(
    "bad",
    [
        "age1short",
        f"{SSH_RECIPIENT} work,laptop",
        "ssh-ed25519 not-base64!",
    ],
)
def test_invalid_recipient_is_rejected_without_echo(tmp_path: Path, bad: str) -> None:
    with pytest.raises(ValueError) as caught:
        render(tmp_path, age_recipients=f"{AGE_RECIPIENT}\n{bad}")

    assert bad not in str(caught.value)


def test_dns_answer_adds_config_without_zone_files(tmp_path: Path) -> None:
    assert not (render(tmp_path / "plain") / "dns").exists()
    out = render(tmp_path / "dns", has_dns=True)

    config = yaml.safe_load((out / "dns" / "config.yaml").read_text())

    assert list(config["zones"]) == ["example.net."]
    assert config["providers"]["cloudflare"]["token"] == "env/CLOUDFLARE_API_TOKEN"
    assert [path.name for path in (out / "dns").iterdir()] == ["config.yaml"]


def test_invalid_deployment_name_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        render(tmp_path, deployment_name="Main Fleet")


def test_invalid_manticora_version_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        render(
            tmp_path,
            has_dns=True,
            manticora_version="1.0.0-extra",
        )


def test_templates_and_presets_have_no_comment_lines(tmp_path: Path) -> None:
    out = render(tmp_path, has_dns=True)
    presets = sorted((Path(__file__).resolve().parents[3] / "astrarium" / "presets").glob("*.yaml"))
    checked = [
        out / "astrarium.yaml",
        out / "topology.yaml",
        out / ".sops.yaml",
        out / ".github" / "dependabot.yml",
        out / ".github" / "workflows" / "check-commit-message-pr.yaml",
        out / ".github" / "workflows" / "deploy.yaml",
        out / ".github" / "workflows" / "dns-deploy.yaml",
        *presets,
    ]

    assert presets
    for path in checked:
        text = path.read_text()
        assert not any(line.lstrip().startswith(("#", "//")) for line in text.splitlines()), path.name


def test_readme_renders_with_and_without_dns(tmp_path: Path) -> None:
    plain = (render(tmp_path / "plain") / "README.md").read_text()
    dns = (render(tmp_path / "dns", has_dns=True) / "README.md").read_text()

    for text in (plain, dns):
        assert text.isascii()
        assert "\n\n\n" not in text
        for marker in (
            "astrarium.yaml",
            "topology.yaml",
            "secrets/astrarium.sops.yaml",
            "runes/",
            "SOPS_AGE_KEY_FILE",
            "arium secrets recipients add",
            "arium keys gen",
            "arium repo doctor",
            "arium repo check",
            "arium config show",
            "arium fleet status",
            "arium fleet deploy",
            "arium fleet provision",
            "arium fleet build --portal",
            "arium hexrift gen-portal",
            "arium fleet ssh",
            "arium fleet pdsh",
            "arium versions bump",
            "arium versions apply",
        ):
            assert marker in text

    assert "dns/" not in plain
    assert "manticora" not in plain
    for marker in ("dns/", "manticora validate", "manticora plan", "manticora deploy"):
        assert marker in dns


def test_skill_renders_with_valid_frontmatter_and_no_leaks(tmp_path: Path) -> None:
    plain = (render(tmp_path / "plain") / ".agents" / "skills" / "astrarium-ops" / "SKILL.md").read_text()
    dns = (render(tmp_path / "dns", has_dns=True) / ".agents" / "skills" / "astrarium-ops" / "SKILL.md").read_text()

    assert plain == dns
    assert plain.isascii()
    assert plain.startswith("---\n")
    _, frontmatter_raw, body = plain.split("---\n", 2)
    frontmatter = yaml.safe_load(frontmatter_raw)
    assert frontmatter["name"] == "astrarium-ops"
    assert frontmatter["description"].startswith("Use when")
    assert len(body.split()) < 500
    assert "\n\n\n" not in plain

    lowered = plain.lower()
    for forbidden in (
        "conglomerate",
        "wlix",
        "orrery",
        "telemt",
        "mskz00",
        "mska00",
        "kza00",
        "jpa00",
        "nla00",
        "usa00",
    ):
        assert forbidden not in lowered

    for marker in (
        "arium repo doctor",
        "arium repo check",
        "arium fleet status",
        "SOPS_AGE_KEY_FILE",
        "SOPS_AGE_KEY",
        "topology.namespace",
        "secrets/astrarium.sops.yaml",
        "arium keys gen",
        "arium secrets recipients remove",
        "arium fleet provision --as root",
        "--with-prepare",
        "--via direct",
        "arium fleet deploy",
        "--allow-dirty",
        "arium fleet build --portal",
        "FAILED(recorded commit unknown)",
        "ssh.family: ipv6",
        "arium versions bump",
        "arium versions apply",
    ):
        assert marker in plain


def test_dependabot_groups_weekly_github_actions(tmp_path: Path) -> None:
    raw = (render(tmp_path) / ".github" / "dependabot.yml").read_text()
    config = yaml.safe_load(raw)

    assert raw.isascii()
    assert config["version"] == 2
    assert config["updates"] == [
        {
            "package-ecosystem": "github-actions",
            "directory": "/",
            "schedule": {"interval": "weekly"},
            "commit-message": {"prefix": "ci", "include": "scope"},
            "labels": ["dependencies"],
            "groups": {"actions": {"patterns": ["*"]}},
        }
    ]


def test_vscode_settings_configures_topology_schema_and_yaml_indent(tmp_path: Path) -> None:
    raw = (render(tmp_path) / ".vscode" / "settings.json").read_text()
    settings = json.loads(raw)

    assert raw.isascii()
    assert "/Users/" not in raw
    assert "/home/" not in raw
    assert settings["yaml.schemas"] == {
        "https://raw.githubusercontent.com/wlix13/HexRift/refs/heads/main/hexrift/components/schema/schema.json": (
            "topology.yaml"
        ),
    }
    assert settings["[yaml]"] == {
        "editor.tabSize": 2,
        "editor.insertSpaces": True,
    }
