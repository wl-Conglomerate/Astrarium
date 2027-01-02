"""CI cast user from host data: NOPASSWD sudo, keys usable only through jump host."""

import hashlib
import io
import secrets
import shlex

from pyinfra.api.exceptions import PyinfraError
from pyinfra.context import host
from pyinfra.facts.files import Sha256File
from pyinfra.operations import files, server

from astrarium.runes._accounts import ensure_system_user, install_authorized_keys
from astrarium.runes._policy import ci_access_action, ci_sudoers_body


def _install_sudoers(user: str, sudoers_path: str) -> None:
    """Validate and atomically install sudoers drop-in with visudo."""

    content = ci_sudoers_body(user)
    expected_sha256 = hashlib.sha256(content.encode()).hexdigest()
    if host.get_fact(Sha256File, path=sudoers_path, _sudo=True) == expected_sha256:
        files.file(
            name=f"Ensure {user} sudoers policy permissions",
            path=sudoers_path,
            mode="0440",
            user="root",
            group="root",
            _sudo=True,
        )
        return

    staged_file = f"/etc/sudoers.d/.astrarium-{user}.{secrets.token_hex(8)}.tmp"
    quoted_staged = shlex.quote(staged_file)
    quoted_dest = shlex.quote(sudoers_path)

    files.put(
        name=f"Stage {user} sudoers policy",
        src=io.StringIO(content),
        dest=staged_file,
        user="root",
        group="root",
        mode="0440",
        _sudo=True,
    )

    server.shell(
        name=f"Validate and install {user} sudoers policy",
        commands=[
            f"/usr/sbin/visudo -cf {quoted_staged} && mv -f {quoted_staged} {quoted_dest}"
            f" && (command -v restorecon >/dev/null 2>&1 && restorecon {quoted_dest} || true)"
            f" || {{ rc=$?; rm -f {quoted_staged}; exit $rc; }}",
        ],
        _sudo=True,
    )


def deploy_ci_access() -> None:
    """Create, revoke or leave alone CI cast identity on non-bastion node."""

    access = host.data.get("astrarium")
    if not isinstance(access, dict):
        raise PyinfraError("ci_access needs host data 'astrarium'; cast it through `arium fleet provision`")

    if access["jump_only"]:
        host.noop("no CI cast identity on a jump host")
        return

    user = access["ci_cast_user"]
    action = ci_access_action(user, access["ci_cast_keys"])

    if action == "noop":
        host.noop("no CI cast identity on this host")
        return

    sudoers_path = f"/etc/sudoers.d/{user}"
    home = f"/home/{user}"

    if action == "revoke":
        files.file(
            name=f"Revoke {user} sudoers policy",
            path=sudoers_path,
            present=False,
            _sudo=True,
        )
        files.file(
            name=f"Revoke {user} authorized_keys",
            path=f"{home}/.ssh/authorized_keys",
            present=False,
            _sudo=True,
        )
        return

    ensure_system_user(user, home)
    install_authorized_keys(
        user,
        home,
        access["ci_cast_keys"],
    )

    _install_sudoers(user, sudoers_path)


deploy_ci_access()
