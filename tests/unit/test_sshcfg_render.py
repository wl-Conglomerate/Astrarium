"""Login users, routes and rendered SSH files."""

import base64
import struct
from dataclasses import replace
from pathlib import Path

import pytest

from astrarium.components.manifest.models import CiControl, ControlSection
from astrarium.components.sshcfg.render import (
    hop_user,
    login_user,
    render_known_hosts,
    render_ssh_config,
    resolve_via,
    ssh_address,
)
from astrarium.errors import InvalidManifest, UsageProblem
from tests.support.hostkeys import ed25519_blob
from tests.support.nodes import make_node


pytestmark = pytest.mark.unit

CONTROL = ControlSection(
    deploy_user="github_actions",
    jump="edge",
    ci=CiControl(cast_user="astrarium_ci"),
)


def _header_only_blob(key_type: str) -> str:
    return base64.b64encode(struct.pack(">I", len(key_type)) + key_type.encode()).decode()


def test_identities_pick_login_users() -> None:
    node = make_node(
        "nlA00",
        ssh_user=None,
        admin_user="operator",
    )
    pinned = make_node(
        "edge",
        role="bastion",
        ssh_user="root",
        admin_user=None,
    )

    assert (
        login_user(
            node,
            "deploy",
            CONTROL,
        )
        == "github_actions"
    )
    assert (
        login_user(
            node,
            "ci",
            CONTROL,
        )
        == "astrarium_ci"
    )
    assert (
        login_user(
            node,
            "admin",
            CONTROL,
        )
        == "operator"
    )
    assert (
        login_user(
            pinned,
            "admin",
            CONTROL,
        )
        == "root"
    )
    assert (
        login_user(
            node,
            "root",
            CONTROL,
        )
        == "root"
    )


def test_hop_uses_deploy_user_except_for_admin() -> None:
    jump = make_node(
        "edge",
        role="bastion",
        ssh_user="keeper",
        admin_user=None,
    )

    assert (
        hop_user(
            jump,
            "ci",
            CONTROL,
        )
        == "github_actions"
    )
    assert (
        hop_user(
            jump,
            "deploy",
            CONTROL,
        )
        == "github_actions"
    )
    assert (
        hop_user(
            jump,
            "admin",
            CONTROL,
        )
        == "keeper"
    )
    assert (
        hop_user(
            jump,
            "root",
            CONTROL,
        )
        == "keeper"
    )


def test_admin_on_unmanaged_node_without_ssh_user_is_invalid() -> None:
    with pytest.raises(InvalidManifest):
        login_user(
            make_node(
                "edge",
                role="bastion",
                admin_user=None,
            ),
            "admin",
            CONTROL,
        )


def test_via_defaults_to_jump_when_configured() -> None:
    assert resolve_via(CONTROL, None) == "jump"
    assert resolve_via(ControlSection(), None) == "direct"
    with pytest.raises(UsageProblem):
        resolve_via(ControlSection(), "jump")


def test_direct_config_has_no_proxyjump_and_no_port_22() -> None:
    nodes = {
        "edge": make_node(
            "edge",
            role="bastion",
            ssh_port=22443,
        ),
        "nlA00": make_node("nlA00"),
    }

    text = render_ssh_config(
        nodes,
        CONTROL,
        "deploy",
        "direct",
        Path("/run/known_hosts"),
    )

    assert "ProxyJump" not in text
    assert "Port 22\n" not in text
    assert "Port 22443\n" in text


@pytest.mark.parametrize(
    "host_keys",
    [
        {"ed25519": "not-a-key"},
        {"rsa": ed25519_blob()},
        {"ed25519": _header_only_blob("ssh-ed25519")},
    ],
)
def test_malformed_or_mislabelled_host_key_is_invalid(host_keys: dict[str, str]) -> None:
    with pytest.raises(InvalidManifest):
        render_known_hosts({"nlA00": make_node("nlA00", host_keys=host_keys)})


def test_ssh_address_picks_family_and_validates_availability() -> None:
    dual = make_node(
        "nlA00",
        ipv4="203.0.113.10",
        ipv6="2001:db8::10",
    )
    v6_only = replace(
        make_node("nlA01", ipv6="2001:db8::11"),
        ipv4=None,
    )
    pinned_v6 = replace(dual, ssh_family="ipv6")
    v4_only = make_node("nlA02", ipv4="203.0.113.12")

    assert ssh_address(dual) == ("203.0.113.10", "ipv4")
    assert ssh_address(dual, "ipv6") == ("2001:db8::10", "ipv6")
    assert ssh_address(v6_only) == ("2001:db8::11", "ipv6")
    assert ssh_address(pinned_v6) == ("2001:db8::10", "ipv6")
    assert ssh_address(pinned_v6, "ipv4") == ("203.0.113.10", "ipv4")
    with pytest.raises(InvalidManifest):
        ssh_address(replace(v4_only, ssh_family="ipv6"))
    with pytest.raises(UsageProblem):
        ssh_address(v4_only, "ipv6")
    with pytest.raises(UsageProblem):
        ssh_address(v6_only, "ipv4")


def test_dual_stack_auto_emits_alt_ipv6_block_with_same_options() -> None:
    nodes = {
        "edge": make_node(
            "edge",
            role="bastion",
            ipv4="198.51.100.20",
            ssh_port=22443,
        ),
        "nlA00": make_node(
            "nlA00",
            ipv4="203.0.113.10",
            ipv6="2001:db8::10",
            ssh_port=2222,
        ),
    }

    text = render_ssh_config(
        nodes,
        CONTROL,
        "deploy",
        "jump",
        Path("/run/known_hosts"),
    )

    assert (
        "Host nlA00\n    HostName 203.0.113.10\n    Port 2222\n    User github_actions\n    ProxyJump edge\n"
    ) in text
    assert (
        "Host nlA00--alt\n    HostName 2001:db8::10\n    Port 2222\n    User github_actions\n    ProxyJump edge\n"
    ) in text
    assert "Host edge--alt" not in text
    assert "AddressFamily" not in text


def test_explicit_family_and_ipv6_only_omit_alt_block() -> None:
    dual = make_node(
        "nlA00",
        ipv4="203.0.113.10",
        ipv6="2001:db8::10",
    )
    pinned = replace(dual, ssh_family="ipv6")
    v6_only = replace(
        make_node("nlA01", ipv6="2001:db8::11"),
        ipv4=None,
    )

    pinned_text = render_ssh_config(
        {"nlA00": pinned},
        CONTROL,
        "deploy",
        "direct",
        Path("/run/known_hosts"),
    )
    forced_v4 = render_ssh_config(
        {"nlA00": dual},
        CONTROL,
        "deploy",
        "direct",
        Path("/run/known_hosts"),
        family="ipv4",
    )
    v6_only_text = render_ssh_config(
        {"nlA01": v6_only},
        CONTROL,
        "deploy",
        "direct",
        Path("/run/known_hosts"),
    )

    assert "HostName 2001:db8::10\n    AddressFamily inet6\n" in pinned_text
    assert "--alt" not in pinned_text
    assert "HostName 203.0.113.10\n    AddressFamily inet\n" in forced_v4
    assert "--alt" not in forced_v4
    assert "HostName 2001:db8::11\n" in v6_only_text
    assert "--alt" not in v6_only_text
    assert "AddressFamily" not in v6_only_text
