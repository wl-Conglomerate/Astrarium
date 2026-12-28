"""Round-trip manifest edits with Prettier-compatible YAML formatting."""

from __future__ import annotations

import io
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.emitter import RoundTripEmitter
from ruamel.yaml.error import CommentMark, YAMLError
from ruamel.yaml.events import MappingEndEvent
from ruamel.yaml.scalarstring import PlainScalarString
from ruamel.yaml.tokens import CommentToken

from astrarium.components.manifest.loader import validation_lines
from astrarium.components.manifest.models import Manifest, VersionPin, XrayRelease
from astrarium.errors import InvalidManifest
from astrarium.runtime import atomic_write


PRINT_WIDTH = 80

_HEAD = re.compile(r"\A(?:[ \t]*(?:[#%][^\n]*)?\n)*---[ \t]*(?:#[^\n]*)?(?:\n|\Z)")
"""Blank, comment and directive lines up to document start marker `---` (ruamel drops them)."""


class _PrettierEmitter(RoundTripEmitter):
    """Round-trip emitter with Prettier bracket spacing on non-empty flow mappings."""

    def expect_first_flow_mapping_key(self) -> None:
        if (
            not isinstance(self.event, MappingEndEvent)
            and not self.canonical
            and self.column <= self.best_width
            and self.flow_context
            and self.flow_context[-1] == "{"
        ):
            space: Any = b" " if self.encoding else " "
            self.stream.write(space)
            self.column += 1
            self.whitespace = True
        super().expect_first_flow_mapping_key()

    def expect_flow_mapping_key(self) -> None:
        if isinstance(self.event, MappingEndEvent):
            self.indent = self.indents.pop()
            popped = self.flow_context.pop()
            if self.canonical:
                self.write_indicator(self.flow_map_separator, False)
                self.write_indent()
            if popped != "":
                self.write_indicator(self.flow_map_end, not self.canonical)
            if self.event.comment and self.event.comment[0]:
                self.write_post_comment(self.event)
            else:
                self.no_newline = False
            self.state = self.states.pop()
            return
        super().expect_flow_mapping_key()


def _yaml() -> YAML:
    handler = YAML(typ="rt")
    handler.Emitter = _PrettierEmitter
    handler.preserve_quotes = True
    handler.width = 4096
    handler.indent(
        mapping=2,
        sequence=4,
        offset=2,
    )
    return handler


def _anchor_name(node: Any) -> str | None:
    anchor = getattr(node, "anchor", None)
    value = getattr(anchor, "value", None)
    return value if isinstance(value, str) and value else None


def _collect_anchors(node: Any, anchors: dict[int, str], seen: set[int]) -> None:
    node_id = id(node)
    if node_id in seen:
        return
    if isinstance(node, (CommentedMap, CommentedSeq)):
        seen.add(node_id)
        name = _anchor_name(node)
        if name is not None:
            anchors[node_id] = name
        items = node.items() if isinstance(node, CommentedMap) else enumerate(node)
        for key, value in items:
            if isinstance(node, CommentedMap):
                _collect_anchors(key, anchors, seen)
            _collect_anchors(value, anchors, seen)
    else:
        name = _anchor_name(node)
        if name is not None:
            anchors[node_id] = name


def _clone_for_measure(node: Any, anchors: dict[int, str], defined: set[int]) -> Any:
    """Copy subtree without comments, replacing external aliases with length-matched placeholders."""

    node_id = id(node)
    name = anchors.get(node_id)
    if name is not None and node_id in defined:
        return PlainScalarString("A" * (len(name) + 1))
    if isinstance(node, CommentedMap):
        if name is not None:
            defined.add(node_id)
        copy = CommentedMap()
        if node.fa.flow_style() is not False:
            copy.fa.set_flow_style()
        if name is not None:
            copy.yaml_set_anchor(name)
        for key, value in node.items():
            copy[_clone_for_measure(key, anchors, defined)] = _clone_for_measure(value, anchors, defined)
        return copy
    if isinstance(node, CommentedSeq):
        if name is not None:
            defined.add(node_id)
        copy = CommentedSeq()
        copy.fa.set_flow_style()
        if name is not None:
            copy.yaml_set_anchor(name)
        for item in node:
            copy.append(_clone_for_measure(item, anchors, defined))
        return copy
    if name is not None:
        defined.add(node_id)
    return node


def _dump_text(node: Any) -> str:
    buffer = io.StringIO()
    _yaml().dump(node, buffer)
    return buffer.getvalue().rstrip("\n")


def _rendered_key_len(key: Any, anchors: dict[int, str]) -> int:
    probe = CommentedMap()
    probe[_clone_for_measure(key, anchors, set())] = None
    rendered = _dump_text(probe)
    if "\n" in rendered or not rendered.endswith(": null"):
        return len(str(key))
    return len(rendered) - len(": null")


def _eol_comment_token(parent: CommentedMap | CommentedSeq, key_or_index: Any, node: CommentedMap) -> Any:
    slot = parent.ca.items.get(key_or_index)
    if slot is not None:
        idx = 2 if isinstance(parent, CommentedMap) else 0
        if slot[idx] is not None:
            return slot[idx]
    if node.ca.comment and node.ca.comment[0] is not None:
        return node.ca.comment[0]
    return None


def _eol_len(token: Any) -> int:
    if token is None or not isinstance(token.value, str):
        return 0
    first_line = token.value.split("\n", 1)[0].rstrip()
    if first_line.startswith("#"):
        return 1 + len(first_line)
    return 0


def _reset_eol_column(token: Any) -> None:
    if token is not None and isinstance(token.value, str) and token.value.lstrip(" ").startswith("#"):
        token.start_mark = CommentMark(0)


def _expand_flow_map(
    node: CommentedMap,
    prefix_len: int,
    child_col: int,
    eol_token: Any,
    anchors: dict[int, str],
    seen: set[int],
) -> None:
    if not node or node.fa.flow_style() is not True:
        _expand_node(node, child_col - 2, anchors, seen)
        return
    # Nodes already in `seen` were defined earlier in document order, so references inside `node` are external aliases.
    copy = _clone_for_measure(node, anchors, set(seen))
    rendered = _dump_text(copy)
    if "\n" in rendered or prefix_len + len(rendered) + _eol_len(eol_token) > PRINT_WIDTH:
        node.fa.set_block_style()
        _reset_eol_column(eol_token)
        _expand_node(node, child_col, anchors, seen)
    else:
        _mark_seen(node, seen)


def _mark_seen(node: Any, seen: set[int]) -> None:
    node_id = id(node)
    if node_id in seen:
        return
    if isinstance(node, (CommentedMap, CommentedSeq)):
        seen.add(node_id)
        items = node.items() if isinstance(node, CommentedMap) else enumerate(node)
        for key, value in items:
            if isinstance(node, CommentedMap):
                _mark_seen(key, seen)
            _mark_seen(value, seen)
    elif _anchor_name(node) is not None:
        seen.add(node_id)


def _expand_node(node: Any, col: int, anchors: dict[int, str], seen: set[int]) -> None:
    node_id = id(node)
    if node_id in seen:
        return
    if isinstance(node, CommentedMap):
        if node.fa.flow_style() is True:
            _mark_seen(node, seen)
            return
        seen.add(node_id)
        for key, value in node.items():
            if isinstance(value, CommentedMap):
                if value.fa.flow_style() is True:
                    prefix_len = col + _rendered_key_len(key, anchors) + 2
                    eol = _eol_comment_token(node, key, value)
                    _expand_flow_map(value, prefix_len, col + 2, eol, anchors, seen)
                else:
                    _expand_node(value, col + 2, anchors, seen)
            elif isinstance(value, CommentedSeq):
                if value.fa.flow_style() is True:
                    _mark_seen(value, seen)
                else:
                    _expand_node(value, col + 2, anchors, seen)
            else:
                _mark_seen(value, seen)
    elif isinstance(node, CommentedSeq):
        if node.fa.flow_style() is True:
            _mark_seen(node, seen)
            return
        seen.add(node_id)
        for index, item in enumerate(node):
            item_val_col = col + 2
            if isinstance(item, CommentedMap):
                if item.fa.flow_style() is True:
                    eol = _eol_comment_token(node, index, item)
                    _expand_flow_map(item, item_val_col, item_val_col, eol, anchors, seen)
                else:
                    _expand_node(item, item_val_col, anchors, seen)
            elif isinstance(item, CommentedSeq):
                if item.fa.flow_style() is True:
                    _mark_seen(item, seen)
                else:
                    _expand_node(item, item_val_col, anchors, seen)
            else:
                _mark_seen(item, seen)


def _expand_overlong_flow_maps(data: CommentedMap) -> None:
    """Switch flow mappings exceeding PRINT_WIDTH to block style without touching flow collections inside them."""

    anchors: dict[int, str] = {}
    _collect_anchors(data, anchors, set())
    _expand_node(data, 0, anchors, set())


def _last_leaf(mapping: CommentedMap, key: Any) -> tuple[CommentedMap, Any]:
    current_map, current_key = mapping, key
    while True:
        child = current_map.get(current_key)
        if isinstance(child, CommentedMap) and child:
            current_map = child
            current_key = next(reversed(child))
        else:
            return current_map, current_key


def _detach_trailing(mapping: CommentedMap, key: Any) -> str:
    leaf_map, leaf_key = _last_leaf(mapping, key)
    slot = leaf_map.ca.items.get(leaf_key)
    if slot is None or slot[2] is None:
        return ""
    token = slot[2]
    value = token.value
    if value == "\n":
        return ""
    if value.startswith("\n"):
        slot[2] = None
        return value
    if "\n" not in value:
        return ""
    first_nl = value.index("\n")
    inline, rest = value[: first_nl + 1], value[first_nl + 1 :]
    if not rest:
        return ""
    token.value = inline
    return f"\n{rest}"


def _detach_last_trailing(mapping: CommentedMap) -> str:
    if not mapping:
        return ""
    return _detach_trailing(mapping, next(reversed(mapping)))


def _attach_trailing(mapping: CommentedMap, key: Any, trailing: str) -> None:
    if not trailing:
        return
    leaf_map, leaf_key = _last_leaf(mapping, key)
    slot = leaf_map.ca.items.get(leaf_key)
    if slot is None:
        leaf_map.ca.items[leaf_key] = [
            None,
            None,
            CommentToken(trailing, CommentMark(0), None),
            None,
        ]
        return
    existing = slot[2]
    if existing is None:
        slot[2] = CommentToken(trailing, CommentMark(0), None)
        return
    suffix = trailing.removeprefix("\n") if existing.value.endswith("\n") else trailing
    existing.value += suffix


def _update_sha256(sha256: CommentedMap, values: dict[str, str]) -> None:
    wanted = dict(sorted(values.items()))
    if set(sha256) == set(wanted):
        for key, digest in wanted.items():
            sha256[key] = digest
        return
    trailing = _detach_last_trailing(sha256)
    for key in list(sha256):
        if key not in wanted:
            del sha256[key]
    for key, digest in wanted.items():
        sha256[key] = digest
    if trailing and sha256:
        _attach_trailing(sha256, next(reversed(sha256)), trailing)


class ManifestEditor:
    """Edits astrarium.yaml in place with ruamel round trip and Prettier formatting."""

    def __init__(self, path: Path) -> None:
        self.path = path
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise InvalidManifest(f"{path} not found") from None
        except (OSError, UnicodeDecodeError) as e:
            raise InvalidManifest(f"{path}: cannot read ({type(e).__name__})") from None
        head = _HEAD.match(text)
        self._head = head.group(0) if head is not None else ""
        self._yaml = _yaml()
        try:
            data = self._yaml.load(text[len(self._head) :])
        except YAMLError as e:
            mark = getattr(
                e,
                "problem_mark",
                None,
            )
            skipped = self._head.count("\n")
            where = "" if mark is None else f" at line {mark.line + 1 + skipped}, column {mark.column + 1}"
            raise InvalidManifest(f"{path}: invalid YAML{where}") from None
        if not isinstance(data, CommentedMap):
            raise InvalidManifest(f"{path}: top level must be a mapping")
        self.data: CommentedMap = data

    def _mapping(self, parent: CommentedMap, key: str) -> CommentedMap:
        if key not in parent or parent[key] is None:
            parent[key] = CommentedMap()
        child = parent[key]
        if not isinstance(child, CommentedMap):
            raise InvalidManifest(f"{self.path.name}: {key} must be a mapping")
        return child

    def set_version(self, component: str, pin: VersionPin, node: str | None = None) -> None:
        """Set `versions.<component>`, or `nodes.<node>.overrides.versions.<component>` with `node`."""

        if node is None:
            target = self._mapping(self.data, "versions")
        else:
            nodes = self.data.get("nodes")
            if not isinstance(nodes, CommentedMap) or node not in nodes:
                raise InvalidManifest(f"{self.path.name}: no node {node!r}")
            target = self._mapping(self._mapping(self._mapping(nodes, node), "overrides"), "versions")
        existing = target.get(component)
        if isinstance(existing, CommentedMap) and isinstance(pin, XrayRelease):
            existing["version"] = pin.version
            sha256 = existing.get("sha256")
            if isinstance(sha256, CommentedMap):
                _update_sha256(sha256, dict(pin.sha256))
            else:
                if "sha256" in existing:
                    trailing = _detach_trailing(existing, "sha256")
                else:
                    trailing = _detach_last_trailing(existing)
                existing["sha256"] = CommentedMap(sorted(pin.sha256.items()))
                if trailing:
                    _attach_trailing(existing, "sha256", trailing)
            return
        trailing = _detach_trailing(target, component) if component in target else _detach_last_trailing(target)
        target[component] = self._pin_value(pin)
        if trailing:
            _attach_trailing(target, component, trailing)

    @staticmethod
    def _pin_value(pin: VersionPin) -> Any:
        if isinstance(pin, XrayRelease):
            value = CommentedMap()
            value["version"] = pin.version
            value["sha256"] = CommentedMap(sorted(pin.sha256.items()))
            return value
        return pin

    def render(self) -> str:
        """Current document as Prettier-formatted YAML text."""

        _expand_overlong_flow_maps(self.data)
        buffer = io.StringIO()
        self._yaml.dump(self.data, buffer)
        return self._head + buffer.getvalue()

    def save(self) -> None:
        """Validate then atomically replace file, keeping its mode."""

        text = self.render()
        try:
            Manifest.model_validate(yaml.safe_load(text))
        except ValidationError as e:
            raise InvalidManifest(f"{self.path.name} after edit: " + "; ".join(validation_lines(e))) from None
        mode = self.path.stat().st_mode & 0o777
        atomic_write(self.path, text, mode=mode)
