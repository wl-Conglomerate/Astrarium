---
name: astrarium-ops
description: Use when deploying, provisioning, onboarding, retiring, rotating keys, bumping versions, or inspecting nodes in an Astrarium deployment repository.
---

# Astrarium Operations

Run preflight checks in order before mutating a deployment: `arium repo doctor`, then `arium repo check`, then `arium fleet status`.

Command exit codes are `0` (OK), `1` (error or declined), `2` (invalid manifest or usage), `3` (partial failure or status mismatch), and `4` (refused or dirty tree; `fleet ssh` passes through the remote ssh exit code, and `fleet pdsh` exits with the failed-node count capped at 255).

## Git and Dirty-Tree Discipline

Commit changes to `astrarium.yaml`, `topology.yaml`, `pyproject.toml`, `uv.lock`, `secrets/`, and `runes/` before running mutating commands, or they exit with code `4` unless `--allow-dirty` is passed.

Never push from an agent session and never create branches tracking `origin/main` (always use `--no-track`).

## Secrets and HexRift Keys

Set `SOPS_AGE_KEY_FILE` locally or `SOPS_AGE_KEY` in CI before running commands that decrypt files under `secrets/`.

Keep the placeholder namespace in `topology.yaml` and store the real `topology.namespace` value inside `secrets/astrarium.sops.yaml`.

Run `arium keys gen` to create missing node key files only (it never rotates existing keys), and commit `secrets/keys/` before deploying.

Run `arium secrets recipients remove <recipient>` to revoke a recipient and rotate data keys across every encrypted file.

## Fresh Node Onboarding

1. Regenerate SSH host keys on fresh provider images that may share template keys, then add the node with verified `host_keys` to `astrarium.yaml`.
2. Add hub or exit nodes to `topology.yaml` and create matching DNS and SSHFP records when the repo manages DNS.
3. Run `arium keys gen <id>` and commit all changes.
4. Run `arium fleet provision --as root --limit <id>`, which enables `--with-prepare` automatically and switches stage 2 to `admin` (pass `--via direct` before a jump host exists).
5. Run `arium fleet deploy --limit <id> --dry-run`, verify the diff, then run `arium fleet deploy --limit <id>`.

## Retiring Nodes and Rebuilding Portals

To retire a hub or exit from load balancing, remove or comment it out in `topology.yaml` while keeping it in `astrarium.yaml` so `ssh`, `pdsh`, `--limit`, `status`, and `provision` keep working, then redeploy affected hubs.

After adding hubs or changing portal inputs, rebuild portal configs outside the repo with `arium fleet build --portal <id> --out /tmp/portals` (or `--portals` for all portals), distribute them, and delete `/tmp/portals`.

## Deploy, Recovery, and Versions

Prefer `arium fleet deploy --dry-run` followed by `--canary <id>` for risky changes.

If a node reports `FAILED(recorded commit unknown)` after a history squash or rebase, verify the dry-run diff and run `arium fleet deploy --force --limit <id>` once to re-record HEAD.

When IPv4 is unreachable on a dual-stack node, run `arium fleet ssh -6` or set `ssh.family: ipv6` (automatic `--alt` IPv6 fallback runs in `OpenSshTransport` for `deploy`, `pdsh`, and `status`, while NullForge casts for `provision` and `versions apply` use the configured primary `ssh.family`).

To update pinned versions, run `arium versions bump <component> <version>`, commit, then run `arium fleet deploy` for xray or `arium versions apply <component>` (or `--changed-since <ref>`) for NullForge pins.
