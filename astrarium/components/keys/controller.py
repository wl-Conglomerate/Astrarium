"""HexRift key files: local generation and decrypted view."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import yaml

from astrarium.components.secrets.keystore import KeyStore, write_private_bytes
from astrarium.components.topology.bridge import gen_keys
from astrarium.core import BaseController
from astrarium.errors import UsageProblem
from astrarium.parallel import run_pool
from astrarium.runtime import RuntimeDir


if TYPE_CHECKING:
    from astrarium.app import AstrariumApp


class KeysController(BaseController["AstrariumApp"]):
    """Only place creating key files, never rotates existing ones."""

    def gen(self, node_ids: list[str]) -> list[str]:
        """Create key files for `node_ids` (default: every hub/exit) that lack one, return created ids."""

        repo = self.app.repo
        store = KeyStore(repo, self.app.sops)
        with RuntimeDir() as runtime:
            ctx = self.app.topology.prepare(runtime, need_keys=False)
            unknown = sorted(set(node_ids) - set(ctx.hexrift))
            if unknown:
                raise UsageProblem(f"not hub/exit nodes of topology.yaml: {', '.join(unknown)}")
            present = store.node_ids()
            target_ids = node_ids or sorted(ctx.hexrift)
            missing = sorted({node_id for node_id in target_ids if node_id not in present})
            keys_dir = runtime.sub("keys")
            # HexRift reuses existing hub keys from same region so region clients share parameters.
            needed_regions = {ctx.hexrift[node_id].region for node_id in missing if ctx.hexrift[node_id].type == "hub"}
            sibling_ids = sorted(
                node_id
                for node_id in present
                if node_id in ctx.hexrift
                and ctx.hexrift[node_id].type == "hub"
                and ctx.hexrift[node_id].region in needed_regions
            )
            if sibling_ids:
                for node_id, plaintext in run_pool(
                    lambda nid: (nid, self.app.sops.decrypt(repo.key_file(nid))),
                    sibling_ids,
                ):
                    write_private_bytes(keys_dir / f"{node_id}.yaml", plaintext)
            created = gen_keys(
                ctx.app,
                missing,
                keys_dir,
            )
            run_pool(
                lambda node_id: store.store(node_id, keys_dir / f"{node_id}.yaml"),
                created,
            )
        return created

    def show(self, node_id: str) -> dict[str, Any]:
        """Decrypted key file of `node_id`."""

        path = self.app.repo.key_file(node_id)
        if not path.is_file():
            raise UsageProblem(f"no key file for {node_id}", hint="run `arium keys gen` first")
        data = yaml.safe_load(self.app.sops.decrypt(path))
        return data if isinstance(data, dict) else {}
