"""Build pipeline shared by build, deploy, status and casts."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from hexrift.app import HexRiftApp

from astrarium.components.manifest.derive import EffectiveNode, effective_nodes
from astrarium.components.manifest.loader import load_manifest
from astrarium.components.manifest.models import Manifest
from astrarium.components.manifest.overlay import overlay_namespace
from astrarium.components.rollout.selection import select
from astrarium.components.secrets.keystore import KeyStore
from astrarium.components.secrets.masking import (
    ValueMasker,
    ci_mask_hook,
    haproxy_secret_values,
    mask_yaml_file,
    secret_json_leaves,
    secret_leaves,
)
from astrarium.components.topology.bridge import (
    BuiltNode,
    HexRiftNode,
    build_nodes,
    derived_identities,
    hexrift_nodes,
    materialize_topology,
    open_hexrift,
    portal_ids,
)
from astrarium.components.topology.bridge import build_portals as render_portals
from astrarium.core import BaseController
from astrarium.errors import InvalidManifest, Refused, UsageProblem
from astrarium.runtime import RuntimeDir, write_private_file


if TYPE_CHECKING:
    from astrarium.app import AstrariumApp


HEXRIFT_COMMANDS = frozenset(
    {
        "share",
        "derive",
        "show",
        "validate",
        "gen-portal",
    }
)

KEYS_DIR_COMMANDS = frozenset(
    {
        "share",
        "gen-portal",
    }
)

DEFAULT_PORTALS_DIR = Path("configs/portals")

KEYS_SUBDIR = "keys"

HEXRIFT_ENV = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "TERM",
        "TMPDIR",
        "VIRTUAL_ENV",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
        "NO_COLOR",
        "FORCE_COLOR",
    }
)
"""Environment names HexRift subprocess inherits (plus LC_*), no sops or index credentials."""


def hexrift_env(environ: Mapping[str, str]) -> dict[str, str]:
    """Filtered env for HexRift child process."""

    return {name: value for name, value in environ.items() if name in HEXRIFT_ENV or name.startswith("LC_")}


def hexrift_usage() -> str:
    """Wrapper usage text listing allowed HexRift subcommands."""

    commands = ", ".join(sorted(HEXRIFT_COMMANDS))
    return (
        "Usage: arium hexrift COMMAND [ARGS...]\n\n"
        f"Allowed commands: {commands}\n"
        "Edit topology with `hexrift nodes ...` directly, build with `arium fleet build`."
    )


@dataclass(frozen=True)
class BuildOutput:
    """Rendered node and portal outputs written into `--out`."""

    nodes: dict[str, BuiltNode]
    skipped: dict[str, str]
    portals: dict[str, Path]


def _resolve_from(base: Path, target: Path) -> Path:
    expanded = target.expanduser()
    return (expanded if expanded.is_absolute() else base / expanded).resolve()


def _out_dir_arg(args: Sequence[str], default: Path) -> Path | None:
    out_dir: str | None = None
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            break
        if arg in ("--out-dir", "-o"):
            if index + 1 >= len(args):
                return None
            out_dir = args[index + 1]
            index += 2
            continue
        if arg.startswith("--out-dir="):
            out_dir = arg.removeprefix("--out-dir=")
        elif arg.startswith("-o="):
            out_dir = arg.removeprefix("-o=")
        elif arg.startswith("-o") and len(arg) > 2:
            out_dir = arg.removeprefix("-o")
        index += 1
    return Path(out_dir) if out_dir is not None else default


@dataclass
class BuildContext:
    """Decrypted, derived state of one run, lives only inside its RuntimeDir."""

    runtime: RuntimeDir
    manifest: Manifest
    overlay: dict[str, Any]
    topology: Path
    app: HexRiftApp
    hexrift: dict[str, HexRiftNode]
    nodes: dict[str, EffectiveNode]
    keys_dir: Path | None
    masker: ValueMasker


def consistency_problems(
    manifest: Manifest,
    nodes: Mapping[str, EffectiveNode],
    hexrift: Mapping[str, HexRiftNode],
) -> list[str]:
    """Topology nodes missing from manifest, or root roles mismatching region types."""

    problems = [
        f"{node_id}: in topology.yaml, missing from astrarium.yaml" for node_id in sorted(set(hexrift) - set(nodes))
    ]
    for node_id in sorted(set(hexrift) & set(nodes)):
        node, region = nodes[node_id], hexrift[node_id]
        if node.root_role != region.type:
            problems.append(f"{node_id}: root role {node.root_role} but {region.type} region {region.region}")
    return problems


def require_domain(manifest: Manifest) -> None:
    """Refused: no HexRift release supports hostname-less exit links yet."""

    if manifest.deployment.domain is None:
        raise Refused(
            "IP-only deployments are not supported yet (deployment.domain missing)",
            hint="IP-only deployments need a HexRift release with hostname-based exit links",
        )


def derive_checked(
    manifest: Manifest,
    topology_src: Path,
    dest: Path,
    namespace: str,
) -> tuple[HexRiftApp, dict[str, HexRiftNode], dict[str, EffectiveNode]]:
    """Materialize topology, open HexRift, derive nodes, refuse hub/exit mismatch.

    Shared derive-and-check sequence for build/deploy (`TopologyController.prepare`) and
    `check.controller.load_build`, so both callers cannot drift apart.
    """

    topology = materialize_topology(
        topology_src,
        dest,
        namespace,
    )
    app = open_hexrift(topology)
    hexrift = hexrift_nodes(app)
    nodes = effective_nodes(manifest, {node_id: node.region for node_id, node in hexrift.items()})
    problems = consistency_problems(
        manifest,
        nodes,
        hexrift,
    )
    if problems:
        raise InvalidManifest(
            "astrarium.yaml and topology.yaml disagree: " + "; ".join(problems), hint="run `arium repo doctor`"
        )
    return (
        app,
        hexrift,
        nodes,
    )


class TopologyController(BaseController["AstrariumApp"]):
    """Decrypt, derive and build into RuntimeDir, never generates keys."""

    def read_overlay(self) -> dict[str, Any]:
        """Decrypted overlay, InvalidManifest when missing."""

        repo = self.app.repo
        if not repo.overlay.is_file():
            raise InvalidManifest(f"{repo.overlay.relative_to(repo.root)} missing", hint="it holds topology.namespace")
        data = yaml.safe_load(self.app.sops.decrypt(repo.overlay))
        if data is None:
            return {}
        if not isinstance(data, dict):
            raise InvalidManifest("secrets overlay: top level must be a mapping")
        return data

    def prepare(self, runtime: RuntimeDir, *, need_keys: bool) -> BuildContext:
        """Decrypt overlay, load manifest, materialize topology, open HexRift, derive nodes, decrypt keys, mask.

        Masker holds namespace, overlay values, HexRift-derived identities and, with `need_keys`, key file
        values. Built with app's mask hook, so every value added here or later (rotated keys, build's
        post-render harvest) reaches CI's `::add-mask::` same way.
        """

        repo = self.app.repo
        overlay = self.read_overlay()
        manifest = load_manifest(repo, overlay)
        require_domain(manifest)
        namespace = overlay_namespace(overlay)
        if namespace is None:
            raise InvalidManifest(
                "secrets overlay lacks topology.namespace", hint="the real namespace lives in the overlay"
            )
        topology = runtime.sub("topology") / "topology.yaml"
        app, hexrift, nodes = derive_checked(
            manifest,
            repo.topology,
            topology,
            namespace,
        )
        masker = ValueMasker(on_add=ci_mask_hook())
        masker.add(namespace)
        masker.add_many(secret_leaves({key: value for key, value in overlay.items() if key != "sops"}))
        masker.add_many(derived_identities(app))
        keys_dir: Path | None = None
        if need_keys:
            keys_dir = KeyStore(repo, self.app.sops).decrypt_all(runtime.sub(KEYS_SUBDIR))
            for key_file in sorted(keys_dir.glob("*.yaml")):
                mask_yaml_file(masker, key_file)
        return BuildContext(
            runtime=runtime,
            manifest=manifest,
            overlay=overlay,
            topology=topology,
            app=app,
            hexrift=hexrift,
            nodes=nodes,
            keys_dir=keys_dir,
            masker=masker,
        )

    def require_keys(self, ctx: BuildContext, node_ids: Iterable[str]) -> None:
        """Refused (exit 4) naming hub/exit nodes without key file."""

        wanted = [node_id for node_id in node_ids if node_id in ctx.hexrift]
        missing = KeyStore(self.app.repo, self.app.sops).missing(wanted)
        if missing:
            raise Refused(
                f"no key file for {', '.join(missing)}", hint="run `arium keys gen` locally and commit secrets/keys/"
            )

    def build(self, ctx: BuildContext, node_ids: list[str], out_dir: Path) -> dict[str, BuiltNode]:
        """Render selected hub/exit nodes, hubs need every exit key (checked first).

        Harvests rendered config.json/haproxy.cfg for derived secrets (Hysteria obfs password,
        self-signed cert private key, HAProxy credential directives) absent from decrypted
        overlay/keys, registering them with ctx.masker so free-text output masks them too.
        """

        if ctx.keys_dir is None:
            raise RuntimeError("prepare(need_keys=True) is required before build")
        unknown = sorted(node_id for node_id in node_ids if node_id not in ctx.hexrift)
        if unknown:
            raise UsageProblem(f"not HexRift nodes: {', '.join(unknown)}")
        needed = set(node_ids)
        if any(ctx.hexrift[node_id].type == "hub" for node_id in node_ids):
            needed |= {node_id for node_id, node in ctx.hexrift.items() if node.type == "exit"}
        self.require_keys(ctx, sorted(needed))
        built = build_nodes(
            ctx.app,
            node_ids,
            ctx.keys_dir,
            out_dir,
        )
        for node in built.values():
            config = json.loads(node.config_json.read_text(encoding="utf-8"))
            ctx.masker.add_many(secret_json_leaves(config))
            ctx.masker.add_many(haproxy_secret_values(node.haproxy_cfg.read_text(encoding="utf-8")))
        return built

    def _refuse_inside_repo(self, out: Path, option: str) -> Path:
        target = _resolve_from(Path.cwd(), out)
        root = self.app.repo.root.resolve()
        if target == root or root in target.parents:
            raise UsageProblem(
                f"{option} {out} is inside deployment repo",
                hint="rendered configs hold private keys: pick dir outside repo",
            )
        return target

    def build_portals(
        self,
        ctx: BuildContext,
        portal_list: Sequence[str],
        out_dir: Path,
        fingerprint: str | None = None,
    ) -> dict[str, Path]:
        """Render selected portals, needing every hub key, harvesting secrets into masker."""

        if ctx.keys_dir is None:
            raise RuntimeError("prepare(need_keys=True) is required before build_portals")
        available = portal_ids(ctx.app)
        unknown = sorted(set(portal_list) - set(available))
        if unknown:
            hint = f"available portals: {', '.join(available)}" if available else "topology.yaml defines no portals"
            raise UsageProblem(f"unknown portal(s): {', '.join(unknown)}", hint=hint)
        hub_ids = sorted(node_id for node_id, node in ctx.hexrift.items() if node.type == "hub")
        self.require_keys(ctx, hub_ids)
        built = render_portals(
            ctx.app,
            list(dict.fromkeys(portal_list)),
            ctx.keys_dir,
            out_dir,
            fingerprint,
        )
        for config_path in built.values():
            config = json.loads(config_path.read_text(encoding="utf-8"))
            ctx.masker.add_many(secret_json_leaves(config))
        return built

    def build_out(
        self,
        limit: str | None,
        out: Path,
        *,
        portals: Sequence[str] = (),
        all_portals: bool = False,
        fp: str | None = None,
    ) -> BuildOutput:
        """`arium fleet build --out`: render selected nodes and/or portals into 0700 dir outside repo."""

        if fp is not None and not portals and not all_portals:
            raise UsageProblem("--fp requires --portal or --portals")
        target = self._refuse_inside_repo(out, "--out")
        if target.exists() and any(target.iterdir()):
            raise UsageProblem(f"--out {out} is not empty")
        with RuntimeDir() as runtime:
            ctx = self.prepare(runtime, need_keys=True)
            wanted_portals: list[str] = []
            if portals or all_portals:
                available = portal_ids(ctx.app)
                if all_portals and not available:
                    raise UsageProblem("topology.yaml defines no portals")
                if portals:
                    unknown = sorted(set(portals) - set(available))
                    if unknown:
                        hint = (
                            f"available portals: {', '.join(available)}"
                            if available
                            else "topology.yaml defines no portals"
                        )
                        raise UsageProblem(f"unknown portal(s): {', '.join(unknown)}", hint=hint)
                wanted_portals = list(dict.fromkeys([*(available if all_portals else ()), *portals]))
            build_nodes_flag = (not wanted_portals) or (limit is not None)
            staged_nodes: dict[str, BuiltNode] = {}
            skipped: dict[str, str] = {}
            if build_nodes_flag:
                selection = select(
                    ctx.nodes,
                    limit,
                    hexrift_only=True,
                )
                selected, skipped = selection.nodes, selection.skipped
                staged_nodes = self.build(
                    ctx,
                    selected,
                    runtime.sub("build"),
                )
            staged_portals: dict[str, Path] = {}
            if wanted_portals:
                staged_portals = self.build_portals(
                    ctx,
                    wanted_portals,
                    runtime.sub("portals"),
                    fp,
                )
            target.mkdir(
                mode=0o700,
                parents=True,
                exist_ok=True,
            )
            target.chmod(0o700)
            result_nodes: dict[str, BuiltNode] = {}
            for node_id, built in staged_nodes.items():
                node_dir = target / node_id
                node_dir.mkdir(mode=0o700, exist_ok=True)
                node_dir.chmod(0o700)
                for source in (built.config_json, built.haproxy_cfg):
                    write_private_file(node_dir / source.name, source.read_text(encoding="utf-8"))
                result_nodes[node_id] = BuiltNode(
                    node_id,
                    node_dir / "config.json",
                    node_dir / "haproxy.cfg",
                    built.haproxy_wanted,
                )
            result_portals: dict[str, Path] = {}
            if staged_portals:
                portals_root = target / "portals"
                portals_root.mkdir(mode=0o700, exist_ok=True)
                portals_root.chmod(0o700)
                for portal_id, source in staged_portals.items():
                    portal_dir = portals_root / portal_id
                    portal_dir.mkdir(mode=0o700, exist_ok=True)
                    portal_dir.chmod(0o700)
                    dest = portal_dir / "config.json"
                    write_private_file(dest, source.read_text(encoding="utf-8"))
                    result_portals[portal_id] = dest
        return BuildOutput(
            nodes=result_nodes,
            skipped=skipped,
            portals=result_portals,
        )

    def hexrift(self, args: list[str]) -> int:
        """Run allowed HexRift command on temp topology with real namespace and decrypted keys."""

        if not args or args[0] in ("--help", "-h"):
            sys.stdout.write(f"{hexrift_usage()}\n")
            return 0
        if args[0] not in HEXRIFT_COMMANDS:
            raise UsageProblem(
                f"arium hexrift runs {', '.join(sorted(HEXRIFT_COMMANDS))}",
                hint="edit topology with `hexrift nodes ...` on topology.yaml directly, build with `arium fleet build`",
            )
        command = args[0]
        rest = args[1:]
        has_help = any(arg in ("--help", "-h") for arg in rest)
        resolved_out_dir: Path | None = None
        if command == "gen-portal" and not has_help:
            out_dir = _out_dir_arg(rest, DEFAULT_PORTALS_DIR)
            if out_dir is not None:
                resolved_out_dir = self._refuse_inside_repo(out_dir, "--out-dir")
        has_keys_dir = any(arg == "--keys-dir" or arg.startswith("--keys-dir=") for arg in rest)
        with RuntimeDir() as runtime:
            ctx = self.prepare(runtime, need_keys=True)
            if ctx.keys_dir is None:
                raise RuntimeError("prepare(need_keys=True) is required before hexrift")
            if resolved_out_dir is not None:
                resolved_out_dir.mkdir(
                    mode=0o700,
                    parents=True,
                    exist_ok=True,
                )
                resolved_out_dir.chmod(0o700)
            extra_keys = (
                ["--keys-dir", str(ctx.keys_dir)]
                if command in KEYS_DIR_COMMANDS and not has_help and not has_keys_dir
                else []
            )
            argv = [
                sys.executable,
                "-m",
                "hexrift",
                "--yaml",
                str(ctx.topology),
                command,
                *extra_keys,
                *rest,
            ]
            return subprocess.run(  # noqa: S603
                argv,
                cwd=Path.cwd(),
                env=hexrift_env(os.environ),
                check=False,
            ).returncode  # noqa: S603
