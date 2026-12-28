"""Workflow hygiene, gating and CLI parity of rendered template."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import click
import pytest
import yaml

from astrarium.app import cli
from tests.support.template import render


pytestmark = pytest.mark.component

CHECK_PATHS = [
    "astrarium.yaml",
    "topology.yaml",
    "pyproject.toml",
    "uv.lock",
    "secrets/**",
    ".sops.yaml",
    "runes/**",
    ".github/**",
]

PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(?:[0-9a-f]{40}|[0-9a-f]{64})$")

DEPLOY_GATE = "vars.ASTRARIUM_DEPLOY == 'enabled'"

CAST_GATE = "vars.ASTRARIUM_CI_CAST == 'enabled'"

FORK_GUARD = "github.event.pull_request.head.repo.full_name == github.repository"


def _triggers(workflow: dict[str, Any]) -> dict[str, Any]:
    # PyYAML reads bare `on` key as boolean True
    return workflow.get("on", workflow.get(True))


def _secrets(node: Any) -> set[str]:
    return set(re.findall(r"secrets\.([A-Z0-9_]+)", yaml.safe_dump(node)))


@pytest.fixture(scope="module")
def workflows(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    out = render(tmp_path_factory.mktemp("template"), has_dns=True)
    return {
        path.name: yaml.safe_load(path.read_text()) for path in sorted((out / ".github" / "workflows").glob("*.yaml"))
    }


def _steps(workflow: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any], dict[str, Any]]]:
    for job_id, job in workflow["jobs"].items():
        for step in job.get("steps", []):
            yield (
                job_id,
                job,
                step,
            )


def _command(words: list[str]) -> click.Command:
    command: click.Command = cli
    for word in words:
        if not isinstance(command, click.Group) or word not in command.commands:
            break
        command = command.commands[word]
    return command


def test_dns_workflows_only_with_dns(tmp_path: Path) -> None:
    names = {path.name for path in (render(tmp_path) / ".github" / "workflows").glob("*.yaml")}

    assert names == {
        "check.yaml",
        "check-commit-message-pr.yaml",
        "deploy.yaml",
        "label-prs.yaml",
        "labels.yaml",
    }


def test_actions_pinned_by_sha_and_checkouts_drop_credentials(workflows: dict[str, dict[str, Any]]) -> None:
    for name, workflow in workflows.items():
        for job_id, _, step in _steps(workflow):
            if "uses" not in step:
                continue
            assert PINNED.match(step["uses"]), f"{name}:{job_id}: {step['uses']}"
            if step["uses"].startswith("actions/checkout@"):
                assert step.get("with", {}).get("persist-credentials") is False, f"{name}:{job_id}"


def test_permissions_explicit_and_write_tokens_never_run_repo_code(workflows: dict[str, dict[str, Any]]) -> None:
    for name, workflow in workflows.items():
        assert "permissions" in workflow, name
        for job_id, job in workflow["jobs"].items():
            assert "permissions" in job, f"{name}:{job_id}"
            if "write" in job["permissions"].values():
                steps = job.get("steps", [])
                assert not any("run" in step for step in steps), f"{name}:{job_id}"
                assert not any(step.get("uses", "").startswith("actions/checkout@") for step in steps), (
                    f"{name}:{job_id}"
                )


def test_run_scripts_take_inputs_through_env_only(workflows: dict[str, dict[str, Any]]) -> None:
    for name, workflow in workflows.items():
        for job_id, _, step in _steps(workflow):
            assert "${{" not in step.get("run", ""), f"{name}:{job_id}:{step.get('name')}"


def test_deploy_is_gated_scoped_and_keeps_secrets_in_environment(workflows: dict[str, dict[str, Any]]) -> None:
    deploy = workflows["deploy.yaml"]
    push = _triggers(deploy)["push"]
    jobs = deploy["jobs"]
    in_env = {job_id for job_id, job in jobs.items() if job.get("environment") == "production"}

    assert push["branches"] == ["main"]
    assert push["paths"] == [path for path in CHECK_PATHS if path != ".github/**"]
    assert all(DEPLOY_GATE in job["if"] for job in jobs.values())
    assert in_env == {
        "build-xray",
        "deploy",
        "versions-apply",
        "provision",
    }
    assert all(CAST_GATE in jobs[job_id]["if"] for job_id in ("versions-apply", "provision"))
    for job_id, job in jobs.items():
        if job_id not in in_env:
            assert _secrets(job) <= {"PHOTON_READ_TOKEN"}, job_id
    for workflow in workflows.values():
        for job in workflow["jobs"].values():
            if "SOPS_AGE_KEY" in _secrets(job):
                assert job.get("environment") == "production"


def test_workflow_arium_flags_exist_on_cli(workflows: dict[str, dict[str, Any]]) -> None:
    checked = 0
    for workflow in workflows.values():
        for _, _, step in _steps(workflow):
            script = step.get("run", "")
            match = re.search(r"uv run arium ((?:[a-z][a-z-]* )+)", script + " ")
            if match is None:
                continue
            command = _command(match.group(1).split())
            known = {opt for param in command.params for opt in [*param.opts, *param.secondary_opts]}
            used = set(re.findall(r"(?<![\w-])--[a-z][a-z0-9-]*", script))
            assert used <= known, f"{command.name}: {sorted(used - known)}"
            checked += 1

    assert checked >= 5


def test_pr_comment_jobs_run_only_for_same_repo_pulls(workflows: dict[str, dict[str, Any]]) -> None:
    """Fork PR comment job never gets pull-requests: write token."""

    assert FORK_GUARD in workflows["check.yaml"]["jobs"]["comment"]["if"]
    assert FORK_GUARD in workflows["dns-validate.yaml"]["jobs"]["comment"]["if"]


def test_manticora_steps_get_cloudflare_token_kept_in_production_environment(
    workflows: dict[str, dict[str, Any]],
) -> None:
    """Every manticora step sees CLOUDFLARE_API_TOKEN, write token secret only reaches production jobs."""

    production_steps = 0
    for name, workflow in workflows.items():
        for job_id, job in workflow["jobs"].items():
            production = job.get("environment") == "production"
            if "CLOUDFLARE_API_TOKEN" in _secrets(job):
                assert production, f"{name}:{job_id}"
            for step in job.get("steps", []):
                if "uv run manticora" not in step.get("run", ""):
                    continue
                assert "CLOUDFLARE_API_TOKEN" in step.get("env", {}), f"{name}:{job_id}:{step.get('name')}"
                if production:
                    assert "CLOUDFLARE_API_TOKEN" in _secrets(step), f"{name}:{job_id}:{step.get('name')}"
                    production_steps += 1

    assert production_steps


def test_all_jobs_have_timeout_minutes(workflows: dict[str, dict[str, Any]]) -> None:
    for name, workflow in workflows.items():
        for job_id, job in workflow["jobs"].items():
            timeout = job.get("timeout-minutes")
            assert isinstance(timeout, int) and timeout > 0, f"{name}:{job_id}"
