"""Round-trip manifest edits keep comments and Prettier-compatible layout."""

from pathlib import Path

import pytest
import yaml

from astrarium.components.manifest.edit import ManifestEditor
from astrarium.components.manifest.models import XrayRelease
from astrarium.errors import InvalidManifest


pytestmark = pytest.mark.component

INDENTED = """\
# Deployment manifest (hand written)
deployment:
  name: test   # used in run ids
  domain: example.net

control:
  ssh_allow:
    - { source: 192.0.2.7, comment: Home SSH }

versions:
  telemt: '3.5.7'   # pinned by hand

nodes:
  nlA00:
    role: exit
    ipv4: 203.0.113.10
"""

PRETTIER_BLOCK = """\
deployment:
  name: test
control:
  ssh_allow:
    - source: 192.0.2.7
      comment: Home SSH
nodes:
  nlA00:
    role: exit
    ipv4: 203.0.113.10
"""

PRETTIER_COMMENTED = PRETTIER_BLOCK.replace("  ssh_allow:\n", "  ssh_allow:\n    # home connection\n")

HEADED = "# fleet manifest\n--- # document start\n" + PRETTIER_BLOCK

RELEASE = XrayRelease(version="v26.3.27", sha256={"x86_64": "a" * 64, "aarch64": "b" * 64})

RELEASE_NEXT = XrayRelease(version="v26.4.1", sha256={"x86_64": "c" * 64, "aarch64": "d" * 64})


@pytest.mark.parametrize(
    "text",
    [
        INDENTED,
        PRETTIER_BLOCK,
        PRETTIER_COMMENTED,
        HEADED,
    ],
)
def test_edits_keep_every_untouched_line(tmp_path: Path, text: str):
    path = tmp_path / "astrarium.yaml"
    path.write_text(text)
    editor = ManifestEditor(path)
    editor.set_version("xray", RELEASE)
    editor.set_version(
        "telemt",
        "3.5.8",
        node="nlA00",
    )
    editor.save()
    result = path.read_text()
    assert all(line in result.splitlines() for line in text.splitlines())
    data = yaml.safe_load(result)
    assert data["versions"]["xray"] == {"version": "v26.3.27", "sha256": {"aarch64": "b" * 64, "x86_64": "a" * 64}}
    assert data["nodes"]["nlA00"]["overrides"]["versions"]["telemt"] == "3.5.8"


def test_prettier_bracket_spacing_and_empty_mapping(tmp_path: Path):
    text = """\
deployment:
  name: test
  names: {}
control:
  ssh_allow:
    - {source: 192.0.2.7, comment: Home SSH}
nodes:
  nlA00:
    role: exit
    ipv4: 203.0.113.10
"""
    expected = """\
deployment:
  name: test
  names: {}
control:
  ssh_allow:
    - { source: 192.0.2.7, comment: Home SSH }
nodes:
  nlA00:
    role: exit
    ipv4: 203.0.113.10
versions:
  telemt: 3.5.8
"""
    path = tmp_path / "astrarium.yaml"
    path.write_text(text)
    editor = ManifestEditor(path)
    editor.set_version("telemt", "3.5.8")
    editor.save()
    assert path.read_text() == expected


def test_overlong_flow_mapping_expands_while_short_stays_inline(tmp_path: Path):
    exact_80 = "    - { source: 192.0.2.7, comment: " + "x" * 42 + " }"
    over_80 = "    - { source: 192.0.2.8, comment: " + "y" * 43 + " }"
    assert len(exact_80) == 80
    assert len(over_80) == 81
    text = (
        "deployment:\n"
        "  name: test\n"
        "control:\n"
        "  ssh_allow:\n"
        f"{exact_80}\n"
        f"{over_80} # long\n"
        "nodes:\n"
        "  nlA00:\n"
        "    role: exit\n"
        "    ipv4: 203.0.113.10\n"
    )
    expected = (
        "deployment:\n"
        "  name: test\n"
        "control:\n"
        "  ssh_allow:\n"
        f"{exact_80}\n"
        "    - # long\n"
        "      source: 192.0.2.8\n"
        f"      comment: {'y' * 43}\n"
        "nodes:\n"
        "  nlA00:\n"
        "    role: exit\n"
        "    ipv4: 203.0.113.10\n"
    )
    path = tmp_path / "astrarium.yaml"
    path.write_text(text)
    editor = ManifestEditor(path)
    editor.save()
    assert path.read_text() == expected


def test_set_version_xray_preserves_blank_line_and_comments(tmp_path: Path):
    text = (
        "deployment:\n"
        "  name: test\n"
        "\n"
        "versions:\n"
        "  telemt: '3.5.7'   # pinned by hand\n"
        "  xray:\n"
        "    version: v26.3.27   # current release\n"
        "    sha256:\n"
        f"      aarch64: {'b' * 64}\n"
        f"      x86_64: {'a' * 64}   # amd64\n"
        "\n"
        "nodes:\n"
        "  nlA00:\n"
        "    role: exit\n"
        "    ipv4: 203.0.113.10\n"
    )
    expected = (
        "deployment:\n"
        "  name: test\n"
        "\n"
        "versions:\n"
        "  telemt: '3.5.7'   # pinned by hand\n"
        "  xray:\n"
        "    version: v26.4.1    # current release\n"
        "    sha256:\n"
        f"      aarch64: {'d' * 64}\n"
        f"      x86_64: {'c' * 64}   # amd64\n"
        "\n"
        "nodes:\n"
        "  nlA00:\n"
        "    role: exit\n"
        "    ipv4: 203.0.113.10\n"
    )
    path = tmp_path / "astrarium.yaml"
    path.write_text(text)
    editor = ManifestEditor(path)
    editor.set_version("xray", RELEASE_NEXT)
    editor.save()
    assert path.read_text() == expected


def test_inserting_xray_moves_blank_line_after_new_pin(tmp_path: Path):
    path = tmp_path / "astrarium.yaml"
    path.write_text(INDENTED)
    editor = ManifestEditor(path)
    editor.set_version("xray", RELEASE)
    editor.save()
    result = path.read_text()
    expected = (
        "# Deployment manifest (hand written)\n"
        "deployment:\n"
        "  name: test   # used in run ids\n"
        "  domain: example.net\n"
        "\n"
        "control:\n"
        "  ssh_allow:\n"
        "    - { source: 192.0.2.7, comment: Home SSH }\n"
        "\n"
        "versions:\n"
        "  telemt: '3.5.7'   # pinned by hand\n"
        "  xray:\n"
        "    version: v26.3.27\n"
        "    sha256:\n"
        f"      aarch64: {'b' * 64}\n"
        f"      x86_64: {'a' * 64}\n"
        "\n"
        "nodes:\n"
        "  nlA00:\n"
        "    role: exit\n"
        "    ipv4: 203.0.113.10\n"
    )
    assert result == expected


def test_save_is_idempotent(tmp_path: Path):
    path = tmp_path / "astrarium.yaml"
    path.write_text(INDENTED)
    first = ManifestEditor(path)
    first.set_version("xray", RELEASE)
    first.save()
    once = path.read_bytes()

    second = ManifestEditor(path)
    second.save()
    assert path.read_bytes() == once


def test_flow_mapping_with_external_alias_stays_inline_when_short(tmp_path: Path):
    text = (
        "deployment:\n"
        "  name: test\n"
        "features:\n"
        "  shared: &shared\n"
        "    alpha: very_long_value_one\n"
        "    beta: very_long_value_two\n"
        "    gamma: very_long_value_three\n"
        "  refs:\n"
        "    - { item: *shared, note: ok }\n"
        "nodes:\n"
        "  nlA00:\n"
        "    role: exit\n"
        "    ipv4: 203.0.113.10\n"
    )
    path = tmp_path / "astrarium.yaml"
    path.write_text(text)
    ManifestEditor(path).save()
    assert path.read_text() == text


def test_document_start_and_lines_before_it_are_kept(tmp_path: Path):
    path = tmp_path / "astrarium.yaml"
    path.write_text(HEADED)
    editor = ManifestEditor(path)
    editor.set_version("telemt", "3.5.8")
    editor.save()
    assert path.read_text().startswith("# fleet manifest\n--- # document start\ndeployment:\n")


@pytest.mark.parametrize(
    "text",
    [
        None,
        "",
        "- a list\n",
        "key: [unclosed\n",
        "---\n",
    ],
)
def test_unreadable_or_non_mapping_manifest_is_invalid(tmp_path: Path, text: str | None):
    path = tmp_path / "astrarium.yaml"
    if text is not None:
        path.write_text(text)
    with pytest.raises(InvalidManifest):
        ManifestEditor(path)


def test_edit_that_breaks_manifest_is_not_written(tmp_path: Path):
    path = tmp_path / "astrarium.yaml"
    path.write_text(PRETTIER_BLOCK)
    editor = ManifestEditor(path)
    editor.set_version("xray", "v26.3.27")
    with pytest.raises(InvalidManifest):
        editor.save()
    assert path.read_text() == PRETTIER_BLOCK


def test_unknown_node_is_refused(tmp_path: Path):
    path = tmp_path / "astrarium.yaml"
    path.write_text(PRETTIER_BLOCK)
    with pytest.raises(InvalidManifest):
        ManifestEditor(path).set_version(
            "telemt",
            "3.5.8",
            node="deA00",
        )
