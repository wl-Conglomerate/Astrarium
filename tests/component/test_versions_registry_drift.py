"""Registry against NullForge runes, gates and uv.lock."""

import pytest
from nullforge.runes import rune_path

from astrarium.components.versions.registry import (
    NULLFORGE_COMPONENTS,
    build_registry,
    tool_stack_versions,
    validate_gate,
)
from tests.support.fleet import fleet, manifest_from


pytestmark = pytest.mark.component


def test_nullforge_components_reference_existing_runes_and_valid_gates():
    for _, (_, _, rune, gate) in NULLFORGE_COMPONENTS.items():
        assert rune_path(rune).is_file(), rune
        validate_gate(gate)


def test_tool_stack_comes_from_uv_lock(tmp_path):
    lock = tmp_path / "uv.lock"
    lock.write_text(
        'version = 1\n\n[[package]]\nname = "hexrift"\nversion = "0.13.0"\n'
        'source = { registry = "https://photon.example.net/simple/" }\n\n'
        '[[package]]\nname = "rich"\nversion = "14.0.0"\nsource = { registry = "https://pypi.org/simple" }\n',
        encoding="utf-8",
    )
    registry = build_registry(manifest_from(fleet()), lock)
    assert registry["hexrift"].owner == "tooling"
    assert "rich" not in registry
    assert tool_stack_versions(lock) == {"hexrift": "0.13.0"}
