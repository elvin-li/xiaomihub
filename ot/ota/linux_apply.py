#!/usr/bin/env python3
"""In-container Linux/HAOS OTA applier: atomic rootfs swap without Docker socket.

Watches `external/ota-apply.request` written by `ot/miio_spec_responder.py`
(or `ot/centralctl_peer.py`) after official `miio_ota.sh` verifies the Xiaomi
signature on `/data/ota_package.tar.xz`.

Reuses `ot/apple_ota_apply.py`'s hardened OCI `.tar.xz` flattener to unpack
into `<rootfs>.next`, patches missing `#!/bin/sh` shebangs on `/usr/bin/*.sh`,
and atomically swaps `<rootfs>` -> `<rootfs>.prev` and `<rootfs>.next` ->
`<rootfs>`, then signals the supervisor to exit cleanly so Docker / HAOS
Supervisor restarts into the updated `central_software_pack`.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "ot", ROOT / "lib", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ota_apply
import ota_common
import runtime
import safeio
from loglimit import write_line

USAGE = """usage: linux_ota_apply.py   (takes no arguments)
In-container Linux/HAOS OTA watcher for external/ota-apply.request."""
_POLL_S = 15.0
_FAIL_BACKOFF_S = 15.0
_MAX_BACKOFF_S = 3600.0
# Failed attempts at one request before it is moved to ota-apply.rejected.
_MAX_ATTEMPTS = 5
_REJECTED_NAME = "ota-apply.rejected"
_MAX_MOUNTINFO = 1024 * 1024
_MAX_SHEBANG_HEAD = 64
_MAX_TAR_MEMBERS = ota_common.MAX_TAR_MEMBERS
_MAX_TAR_BYTES = ota_common.MAX_TAR_BYTES

_confined_path = ota_common.confined_path


def _read_file_capped(path: Path, max_bytes: int = 8 * 1024 * 1024) -> bytes:
    return safeio.read_bytes_capped(path, max_bytes, truncate=True) or b""


_PRUNE_PATHS = (
    "usr/sbin/nginx",
    "etc/nginx",
    "etc/autowebconfig",
    "usr/html",
    "usr/bin/tcpdump",
    "usr/bin/hexedit",
    "usr/bin/htop",
    "usr/sbin/iw",
    "usr/bin/pcre2grep",
    "usr/bin/pcre2test",
    "usr/bin/bt_service",
    "usr/bin/centralCtl_service",
    "usr/bin/othook_service",
    "usr/bin/file_sync_secondary",
    "usr/bin/ot_service",
    "usr/bin/basegw_service",
    "usr/bin/miio_auto_ota",
    "usr/bin/monitor_service",
    "usr/bin/http_service",
    "usr/bin/openssl",
    "usr/bin/sqlite3",
    "usr/bin/log_recorder",
    "etc/log_recorder",
    "etc/init.d/S02log-recorder",
    "usr/sbin/sysctl",
    "usr/sbin/perpboot",
    "usr/sbin/perpctl",
    "usr/sbin/perpd",
    "usr/sbin/perphup",
    "usr/sbin/perpls",
    "usr/sbin/perpok",
    "usr/sbin/perpstat",
    "usr/sbin/sissylog",
    "etc/perp",
    "usr/lib/ossl-modules/legacy.so",
    "usr/lib/engines-3",
    "usr/share/ca-certificates/mozilla",
    "usr/share/zoneinfo/posix",
    "usr/share/zoneinfo/right",
    # Broken procps-ng / ncurses ELFs (replaced by BusyBox symlinks below)
    "usr/bin/top",
    "usr/bin/ps",
    "usr/bin/watch",
    "usr/bin/tload",
    "usr/bin/pgrep",
    "usr/bin/pkill",
    "usr/bin/pwait",
    "usr/bin/vmstat",
    "usr/bin/pmap",
    "usr/bin/free",
    "usr/bin/kill",
    "usr/bin/slabtop",
    "usr/bin/pidof",
    "usr/bin/pwdx",
    "usr/bin/uptime",
    "usr/bin/w",
    # Unused vendor tools / scripts (never delete property_service, hotdatasync_secondary,
    # central_service, zstd, stunnel, rsync, libstunnel.so, jshon, mips_callapi,
    # or libjansson.so* so OTA compatibility auto-fallback remains intact)
    "usr/bin/mosquitto_pub",
    "usr/bin/mosquitto_sub",
    "usr/bin/mosquitto_rr",
    "usr/bin/mips_sub",
    "usr/bin/libdeflate-gunzip",
    "usr/bin/upload_log",
    "usr/bin/upload_log.sh",
    "usr/bin/ldd",
    "usr/bin/rsync-ssl",
    "usr/bin/stunnel3",
    "usr/bin/perp_reset_record",
    "usr/bin/run_mips_broker.sh",
    "usr/bin/sys_stat.sh",
    "usr/bin/diag_tcpdump.sh",
    "usr/bin/zstdgrep",
    "usr/bin/zstdless",
    # Unused share trees
    "usr/share/applications",
    "usr/share/icons",
    "usr/share/pixmaps",
    "usr/share/terminfo",
    "usr/share/udhcpc",
    # Dead configs & init scripts
    "etc/ssl/openssl.cnf.dist",
    "etc/ssl/ct_log_list.cnf.dist",
    "etc/ssl/misc",
    "etc/stunnel",
    "etc/libnl",
    "etc/logrotate.d",
    "etc/crontabs",
    "etc/inittab",
    "etc/network",
    "etc/init.d/rcS",
    "etc/init.d/rcK",
    "etc/init.d/S01syslogd",
    "etc/init.d/S30wait-async",
    "etc/init.d/S40post_ota",
    "etc/init.d/S50runlevel-setup",
    "etc/profile.d/set_perp_base.sh",
)
_BUSYBOX_APPLETS = ("ps", "kill", "uptime", "free", "pidof", "pgrep", "pkill", "top", "watch")
_CERT_HASH_RE = re.compile(r"^[0-9a-fA-F]{8}\.\d+$")
_DEAD_OTHOOK_METHODS = frozenset({"csp_diag_tcpdump", "csp_config_loglevel", "async_device_feedback_log"})


def _symlink_exists_in_rootfs(rootfs: Path, link: Path) -> bool:
    try:
        raw_target = os.readlink(link)
    except OSError:
        return False
    root_real = os.path.realpath(rootfs)
    if raw_target.startswith("/"):
        cand = os.path.realpath(os.path.join(root_real, raw_target.lstrip("/")))
    else:
        cand = os.path.realpath(os.path.join(os.path.dirname(os.path.realpath(link)), raw_target))
    if cand != root_real and not cand.startswith(root_real.rstrip(os.sep) + os.sep):
        return False
    return os.path.exists(cand)


def prune_miot_rootfs(rootfs: Path) -> int:
    """Prune unused vendor bloat & de-shelled binaries from `central_software_pack`.

    Preserves 100% of Xiaomi's official Primary + Secondary central hub services
    (`central_service`, `file_sync_*`, `hotdatasync_*`, `automation_service`,
    `autoLocal_service`, `autoWebConfig_service`, `mosquitto` + `libmosq_central_plugin.so`,
    `miio_ota`, `stunnel`, `rsync`, `zstd`, `jshon`, `mips_callapi`, and all
    required glibc/SDK shared libraries) while removing replaced shells, broken
    procps-ng/ncurses binaries, dead compiler/debug libraries, and fixing
    `etc/ssl/certs` symlinks for `libcurl.so.4`.
    """
    miio_ota = _confined_path(rootfs, "usr", "bin", "miio_ota")
    busybox = _confined_path(rootfs, "usr", "bin", "busybox")
    if miio_ota is None or busybox is None or not (miio_ota.is_file() and busybox.is_file()):
        return 0

    removed = 0
    for rel in _PRUNE_PATHS:
        parts = Path(rel).parts
        parent_confined = _confined_path(rootfs, *parts[:-1]) if len(parts) > 1 else rootfs
        if parent_confined is None:
            continue
        p = parent_confined / parts[-1]
        if (
            len(parts) == 3
            and parts[:2] == ("usr", "bin")
            and parts[2] in _BUSYBOX_APPLETS
            and p.is_symlink()
        ):
            try:
                if os.readlink(p) == "busybox":
                    continue
            except OSError:
                pass
        if p.exists() or p.is_symlink():
            try:
                if p.is_dir() and not p.is_symlink():
                    shutil.rmtree(p)
                else:
                    p.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass

    lib_dir = _confined_path(rootfs, "usr", "lib")
    if lib_dir is not None and lib_dir.is_dir() and not lib_dir.is_symlink():
        dead_prefixes = (
            "libgfortran.so",
            "libgomp.so",
            "libpcap.so",
            "libnl-",
            "libpcre2-",
            "libstdc++.so",
            "libform.so",
            "libmenu.so",
            "libpanel.so",
            "libncurses.so",
            "libncursesw.so",
            "libtinfo.so",
            "libprocps.so",
            "libatomic_ops",
            "libmosquittopp.so",
        )
        for entry in list(lib_dir.iterdir()):
            if entry.name.startswith(dead_prefixes):
                try:
                    entry.unlink(missing_ok=True)
                    removed += 1
                except OSError:
                    pass
    zi_dir = _confined_path(rootfs, "usr", "share", "zoneinfo")
    if zi_dir is not None and zi_dir.is_dir() and not zi_dir.is_symlink():
        keep_zi = frozenset({"Asia", "UTC", "PRC", "GMT", "Universal", "localtime"})
        for entry in list(zi_dir.iterdir()):
            if entry.name in keep_zi:
                continue
            try:
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry)
                else:
                    entry.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass

    bin_dir = _confined_path(rootfs, "usr", "bin")
    if bin_dir is not None and bin_dir.is_dir() and not bin_dir.is_symlink():
        for applet in _BUSYBOX_APPLETS:
            link_path = bin_dir / applet
            try:
                if link_path.is_symlink():
                    if os.readlink(link_path) == "busybox":
                        continue
                    link_path.unlink(missing_ok=True)
                elif link_path.exists():
                    link_path.unlink(missing_ok=True)
                link_path.symlink_to("busybox")
            except OSError:
                pass

    ca_share = _confined_path(rootfs, "usr", "share", "ca-certificates")
    if ca_share is not None and ca_share.is_dir() and not ca_share.is_symlink():
        try:
            if not any(ca_share.iterdir()):
                ca_share.rmdir()
                removed += 1
        except OSError:
            pass

    certs_dir = _confined_path(rootfs, "etc", "ssl", "certs")
    if certs_dir is not None and certs_dir.is_dir() and not certs_dir.is_symlink():
        bundle = certs_dir / "ca-certificates.crt"
        has_bundle = bundle.is_file() and not bundle.is_symlink()
        for entry in list(certs_dir.iterdir()):
            if not entry.is_symlink():
                continue
            if entry.name.endswith(".pem"):
                if not _symlink_exists_in_rootfs(rootfs, entry):
                    try:
                        entry.unlink(missing_ok=True)
                        removed += 1
                    except OSError:
                        pass
            elif has_bundle and _CERT_HASH_RE.fullmatch(entry.name):
                try:
                    if os.readlink(entry) != "ca-certificates.crt":
                        entry.unlink(missing_ok=True)
                        entry.symlink_to("ca-certificates.crt")
                except OSError:
                    pass
        ssl_dir = _confined_path(rootfs, "etc", "ssl")
        if has_bundle and ssl_dir is not None and ssl_dir.is_dir() and not ssl_dir.is_symlink():
            cert_pem = ssl_dir / "cert.pem"
            try:
                if cert_pem.is_symlink():
                    if os.readlink(cert_pem) != "certs/ca-certificates.crt":
                        cert_pem.unlink(missing_ok=True)
                        cert_pem.symlink_to("certs/ca-certificates.crt")
                elif not cert_pem.exists():
                    cert_pem.symlink_to("certs/ca-certificates.crt")
            except OSError:
                pass
    return removed


def log(msg: str) -> None:
    write_line(sys.stderr, f"[linux-ota] {msg}\n")


def _safe_extract_tar(tar_path: Path, dest_dir: Path) -> None:
    """Safely extract a flattened rootfs tar into `dest_dir`, blocking traversal."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    root_real = dest_dir.resolve()
    member_count = 0
    total_bytes = 0
    with ota_common.open_regular_nofollow(tar_path) as fp, tarfile.open(fileobj=fp, mode="r:*") as tf:
        for member in tf:
            member_count, total_bytes = ota_common.account_tar_member(
                member,
                member_count,
                total_bytes,
                max_members=_MAX_TAR_MEMBERS,
                max_bytes=_MAX_TAR_BYTES,
                label="tar",
            )
            raw_name = (member.name or "").strip()
            if not raw_name.lstrip("./"):
                continue
            name = ota_common.safe_member_path(raw_name)
            parts = Path(name).parts
            cur = dest_dir
            for part in parts[:-1]:
                cur = cur / part
                if cur.is_symlink():
                    raise ValueError(f"symlink parent in tar: {member.name!r}")
            target = (root_real / name).resolve()
            if target != root_real and root_real not in target.parents:
                raise ValueError(f"target escapes rootfs: {member.name!r}")
            if member.isdev() or member.isfifo():
                continue
            if member.issym():
                link_target = member.linkname or ""
                if "\x00" in link_target:
                    raise ValueError("NUL in symlink target")
            elif member.islnk():
                link_name = ota_common.safe_member_path(member.linkname or "")
                link_real = (root_real / link_name).resolve()
                if link_real != root_real and root_real not in link_real.parents:
                    raise ValueError(f"hard link escapes rootfs: {member.linkname!r}")
                member.linkname = link_name
            member.name = name
            if hasattr(tarfile, "fully_trusted_filter"):
                tf.extract(member, path=dest_dir, set_attrs=False, filter="fully_trusted")
            else:
                tf.extract(member, path=dest_dir, set_attrs=False)
            if member.isfile() or member.isdir():
                try:
                    os.chmod(dest_dir / name, member.mode & 0o777)
                except OSError:
                    pass


def _patch_text_file(
    rootfs: Path,
    rel_parts: tuple[str, ...],
    transform,
    *,
    default_mode: int = 0o755,
) -> bool:
    """Apply `transform(text) -> new_text` to a confined regular file when changed."""
    target = _confined_path(rootfs, *rel_parts)
    if target is None or not target.is_file() or target.is_symlink():
        return False
    raw = safeio.read_bytes_capped(target, 512 * 1024, follow_symlinks=False)
    if raw is None:
        return False
    try:
        st_mode = target.lstat().st_mode & 0o777
    except OSError:
        st_mode = default_mode
    old_text = raw.decode("utf-8", "replace")
    new_text = transform(old_text)
    if new_text is None or new_text == old_text:
        return False
    safeio.atomic_write_bytes(
        target,
        new_text.encode("utf-8"),
        mode=st_mode or default_mode,
        refuse_symlink=True,
        sync=False,
    )
    return True


def patch_miot_rootfs_bugs(rootfs: Path) -> int:
    """Idempotently patch known shell/config bugs inside `central_software_pack`."""
    patched = 0

    for script_name in (
        "basegw_system_restore.sh",
        "basegw_system_restore_and_reboot.sh",
        "basegw_system_clear_net_data.sh",
    ):
        shim = (
            "#!/bin/sh\n"
            f'logger "disabled destructive XiaomiHub shim: {script_name}" 2>/dev/null || true\n'
            "exit 0\n"
        )
        if _patch_text_file(rootfs, ("usr", "bin", script_name), lambda _old, s=shim: s, default_mode=0o755):
            patched += 1

    clear_app_shim = (
        "#!/bin/sh\n"
        'logger "basegw_system_clear_app_data_and_reboot.sh: preserving /data" 2>/dev/null || true\n'
        "http_token=$(mgetprop persist.http.access_token 2>/dev/null || true)\n"
        "http_token_expire=$(mgetprop persist.http.expire_time 2>/dev/null || true)\n"
        'if [ -n "$http_token" ]; then\n'
        '    msetprop persist.http.access_token "$http_token" 2>/dev/null || true\n'
        "fi\n"
        'if [ -n "$http_token_expire" ]; then\n'
        '    msetprop persist.http.expire_time "$http_token_expire" 2>/dev/null || true\n'
        "fi\n"
        "exit 0\n"
    )
    if _patch_text_file(
        rootfs,
        ("usr", "bin", "basegw_system_clear_app_data_and_reboot.sh"),
        lambda _old: clear_app_shim,
        default_mode=0o755,
    ):
        patched += 1

    def _patch_ota_on_online(text: str) -> str:
        out = text if text.startswith("#!") else "#!/bin/sh\n" + text
        idx = 0

        def _repl(_m: re.Match[str]) -> str:
            nonlocal idx
            idx += 1
            return 'OT_MESSAGE_ID="${RANDOM:-$$}"' if idx == 1 else f'OT_MESSAGE_ID="${{RANDOM:-$(($$ + {idx - 1}))}}"'

        return re.sub(r'OT_MESSAGE_ID="\$RANDOM"', _repl, out)

    if _patch_text_file(rootfs, ("usr", "bin", "miio_ota_on_online.sh"), _patch_ota_on_online, default_mode=0o755):
        patched += 1

    if _patch_text_file(
        rootfs,
        ("usr", "bin", "get_autowebconfig_url.sh"),
        lambda text: re.sub(r"(?m)^([ \t]*)reply_error[ \t]*$", r'\1reply_error "$@"', text),
        default_mode=0o755,
    ):
        patched += 1

    mgetconfig_fixed = (
        "#!/bin/sh\n\n"
        "help(){\n"
        '    echo "Usage: mgetconfig.sh -f CONFIG_FILE -K CONFIG_KEY" >&2\n'
        "    exit 1\n"
        "}\n\n"
        "CONFIG_FILE=\n"
        "CONFIG_KEY=\n\n"
        "while getopts 'f:K:h' OPT; do\n"
        "    case $OPT in\n"
        '        f) CONFIG_FILE="$OPTARG";;\n'
        '        K) CONFIG_KEY="$OPTARG";;\n'
        "        h) help;;\n"
        "        ?) help;;\n"
        "    esac\n"
        "done\n\n"
        'if [ -z "$CONFIG_FILE" ] || [ -z "$CONFIG_KEY" ]; then\n'
        "    help\n"
        "fi\n\n"
        'if [ ! -f "$CONFIG_FILE" ]; then\n'
        '    echo "Config file does not exist" >&2\n'
        "    exit 1\n"
        "fi\n\n"
        'CONFIG_VALUE=$(awk -v key="$CONFIG_KEY" \'\n'
        "{\n"
        '    sub(/#.*/, "")\n'
        '    idx = index($0, "=")\n'
        "    if (idx == 0) next\n"
        "    k = substr($0, 1, idx - 1)\n"
        '    gsub(/^[ \\t]+|[ \\t]+$/, "", k)\n'
        "    if (k == key) {\n"
        "        v = substr($0, idx + 1)\n"
        '        gsub(/^[ \\t\\r]+|[ \\t\\r]+$/, "", v)\n'
        "        print v\n"
        "        exit\n"
        "    }\n"
        '}\' "$CONFIG_FILE")\n'
        'if [ -n "$CONFIG_VALUE" ]; then\n'
        '    echo "$CONFIG_VALUE"\n'
        "fi\n"
    )
    if _patch_text_file(rootfs, ("usr", "bin", "mgetconfig.sh"), lambda _old: mgetconfig_fixed, default_mode=0o755):
        patched += 1

    def _patch_set_autowebconfig(text: str) -> str:
        return re.sub(
            r"(?m)^[ \t]*kill -9 \$\(cat /var/run/autowebconfig_nginx\.pid\)[ \t]*$",
            (
                "if [ -s /var/run/autowebconfig_nginx.pid ]; then\n"
                "    nginx_pid=$(cat /var/run/autowebconfig_nginx.pid 2>/dev/null)\n"
                '    [ -n "$nginx_pid" ] && kill -9 "$nginx_pid" 2>/dev/null || true\n'
                "fi"
            ),
            text,
        )

    if _patch_text_file(rootfs, ("usr", "bin", "set_autowebconfig_env.sh"), _patch_set_autowebconfig, default_mode=0o755):
        patched += 1

    diag_ping_fixed = (
        "#!/bin/sh\n"
        "# diag_ping\n"
        "reply_error()\n"
        "{\n"
        '    logger "diag_ping: Invalid params"\n'
        '    if [ -n "$2" ] && [ -n "$3" ]; then\n'
        '        mips_pub -i "$2" -t "$3" -m "{\\"id\\":$2,\\"error\\":{\\"code\\":-1,\\"message\\":\\"invalid params\\"}}"\n'
        "    fi\n"
        "}\n\n"
        'params=$(echo "$1" | jshon -e "params")\n'
        'if [ -z "$params" ]; then\n'
        '    reply_error "$@"\n'
        "    exit 1\n"
        "fi\n"
        'addr=$(echo "$params" | jshon -e "addr" -u)\n'
        'case "$addr" in\n'
        '    ""|-*|*[!A-Za-z0-9._:-]*)\n'
        '        reply_error "$@"\n'
        "        exit 1\n"
        "        ;;\n"
        "esac\n"
        'count=$(echo "$params" | jshon -e "count" -u)\n'
        'if [ -z "$count" ]; then\n'
        "    count=10\n"
        "fi\n"
        'case "$count" in\n'
        '    ""|*[!0-9]*)\n'
        '        reply_error "$@"\n'
        "        exit 1\n"
        "        ;;\n"
        "esac\n"
        'if [ "$count" -lt 1 ] || [ "$count" -gt 20 ]; then\n'
        '    reply_error "$@"\n'
        "    exit 1\n"
        "fi\n\n"
        'if [ "$count" = "1" ]; then\n'
        '    ping_result=$(ping -c 1 -W 2 -- "$addr")\n'
        '    echo "$ping_result" | logger\n'
        '    if [ -n "$2" ] && [ -n "$3" ]; then\n'
        '        ping_result_str=$(jshon -s "$ping_result")\n'
        '        mips_pub -i "$2" -t "$3" -m "{\\"id\\":$2,\\"result\\":$ping_result_str}"\n'
        "    fi\n"
        "else\n"
        '    if [ -n "$2" ] && [ -n "$3" ]; then\n'
        '        mips_pub -i "$2" -t "$3" -m "{\\"id\\":$2,\\"result\\":[\\"OK\\"]}"\n'
        "    fi\n"
        '    ping -c "$count" -W 2 -- "$addr" | logger\n'
        "fi\n"
    )
    if _patch_text_file(rootfs, ("usr", "bin", "diag_ping.sh"), lambda _old: diag_ping_fixed, default_mode=0o755):
        patched += 1

    def _patch_othook(text: str) -> str | None:
        try:
            obj = json.loads(text)
        except ValueError:
            return None
        if not isinstance(obj, dict):
            return None
        hooks = obj.get("message_hooks")
        if not isinstance(hooks, list):
            return None
        filtered = [
            h
            for h in hooks
            if not (isinstance(h, dict) and h.get("method") in _DEAD_OTHOOK_METHODS)
        ]
        if len(filtered) == len(hooks):
            return None
        obj["message_hooks"] = filtered
        return json.dumps(obj, separators=(",", ":"))

    if _patch_text_file(rootfs, ("etc", "othook_config.json"), _patch_othook, default_mode=0o644):
        patched += 1

    def _patch_mosq_conf(text: str) -> str:
        updated = re.sub(r"(?m)^address\s+localhost:8884\s*$", "address 127.0.0.1:8884", text)
        if re.search(r"(?m)^connection\s+remote-broker\b", updated):
            if re.search(r"(?m)^notifications\b", updated):
                updated = re.sub(r"(?m)^notifications\b.*$", "notifications false", updated)
            else:
                if not updated.endswith("\n"):
                    updated += "\n"
                updated += "notifications false\n"
        return updated

    if _patch_text_file(
        rootfs,
        ("etc", "mqtt_server_service", "mosquitto.conf"),
        _patch_mosq_conf,
        default_mode=0o644,
    ):
        patched += 1

    return patched


def patch_rootfs_shebangs(rootfs: Path) -> int:
    """Prepend `#!/bin/sh` to executable `usr/bin/*.sh` scripts missing a shebang."""
    bin_dir = _confined_path(rootfs, "usr", "bin")
    if bin_dir is None or not bin_dir.is_dir():
        return 0
    patched = 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    for script in sorted(bin_dir.glob("*.sh")):
        if not script.is_file() or script.is_symlink():
            continue
        try:
            fd = os.open(script, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111) or st.st_size > 256 * 1024:
                    continue
                head = os.read(fd, _MAX_SHEBANG_HEAD)
                if head.startswith(b"#!"):
                    continue
                rest = os.read(fd, 256 * 1024)
            finally:
                os.close(fd)
            safeio.atomic_write_bytes(
                script,
                b"#!/bin/sh\n" + head + rest,
                mode=st.st_mode & 0o777,
                refuse_symlink=True,
            )
            patched += 1
        except OSError:
            continue
    return patched


def _mount_points() -> set[str]:
    """Mount points of this mount namespace (a bind of the same filesystem has the same st_dev)."""
    out: set[str] = set()
    raw = _read_file_capped(Path("/proc/self/mountinfo"), _MAX_MOUNTINFO)
    for line in raw.decode("utf-8", "replace").splitlines():
        fields = line.split(" ")
        if len(fields) > 4:
            mp = fields[4]
            for esc, ch in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
                mp = mp.replace(esc, ch)
            out.add(mp)
    return out


def _rmtree_confined(path: Path) -> None:
    """`shutil.rmtree` that refuses a tree holding a mount point.

    The live rootfs carries the entrypoint's bind mounts (`data` is a bind of
    /data itself); once it is renamed to `.prev`, rmtree would walk through
    them and delete the volume.
    """
    if path.is_symlink():
        raise OSError(f"refusing to remove symlink {path}")
    real = os.path.realpath(path)
    for mp in _mount_points():
        if mp == real or mp.startswith(real.rstrip(os.sep) + os.sep):
            raise OSError(f"refusing to remove {path}: {mp} is a mount point")
    top_dev = os.lstat(real).st_dev
    for dirpath, dirnames, _files in os.walk(real, followlinks=False):
        for name in dirnames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            if os.path.ismount(full) or os.lstat(full).st_dev != top_dev:
                raise OSError(f"refusing to remove {path}: {full} is a mount point")
    shutil.rmtree(real)


def apply_package_to_rootfs(pkg_path: Path, rootfs_dir: Path) -> Path:
    """Unpack OCI `.tar.xz` package and atomically swap into `rootfs_dir`."""
    rootfs_dir = rootfs_dir.resolve()
    parent = rootfs_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    next_dir = parent / f"{rootfs_dir.name}.next"
    prev_dir = parent / f"{rootfs_dir.name}.prev"
    if next_dir.exists():
        _rmtree_confined(next_dir)

    import apple_ota_apply as _aoa

    try:
        with tempfile.TemporaryDirectory(prefix=".xh-ota-stage-", dir=str(parent)) as stage:
            flat_tar = Path(stage) / "rootfs.tar"
            _aoa.extract_rootfs_tar(pkg_path, flat_tar)
            _safe_extract_tar(flat_tar, next_dir)
            try:
                flat_tar.unlink(missing_ok=True)
            except OSError:
                pass

        prune_miot_rootfs(next_dir)
        patch_rootfs_shebangs(next_dir)
        patch_miot_rootfs_bugs(next_dir)

        if prev_dir.exists():
            _rmtree_confined(prev_dir)
        moved = rootfs_dir.exists()
        if moved:
            os.replace(rootfs_dir, prev_dir)
        try:
            os.replace(next_dir, rootfs_dir)
        except OSError:
            if moved:
                # put the live tree back: it holds the entrypoint's mounts
                try:
                    os.replace(prev_dir, rootfs_dir)
                except OSError:
                    pass
            raise
    except BaseException:
        if next_dir.exists():
            try:
                _rmtree_confined(next_dir)
            except OSError:
                pass
        raise
    return rootfs_dir


def _cleanup_stale_ota_trees(rootfs_dir: Path) -> None:
    """Reclaim `.prev` / `.next` / `.xh-ota-stage-*` directories left from earlier OTA swaps."""
    try:
        base = rootfs_dir.resolve()
    except OSError:
        return
    parent = base.parent
    if not parent.is_dir():
        return
    for name in (f"{base.name}.prev", f"{base.name}.next"):
        cand = parent / name
        try:
            st = cand.lstat()
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            try:
                _rmtree_confined(cand)
            except OSError:
                pass
    try:
        with os.scandir(parent) as it:
            for ent in it:
                if ent.name.startswith(".xh-ota-stage-") and ent.is_dir(follow_symlinks=False):
                    try:
                        _rmtree_confined(Path(ent.path))
                    except OSError:
                        pass
    except OSError:
        pass


def _resolve_data_package(pkg_field: str, data_root: Path) -> Path | None:
    """Map `/data/<rel>` strictly onto a regular non-symlink file under `data_root`."""
    try:
        return ota_common.resolve_data_package(pkg_field, data_root, allow_symlinks=False)
    except ValueError:
        return None


def invalidate_native_compat_caches(data_root: Path) -> int:
    """Remove cached ELF ABI/protocol probe results so an OTA swap re-verifies binaries."""
    from ot.mips import compat as mips_compat

    return mips_compat.invalidate_all_compat_caches(data_root)


def audit_native_pack_compat(rootfs: Path, data_root: Path) -> dict[str, tuple[bool, str]]:
    """Run static protocol/ABI compatibility checks on unpacked vendor binaries after OTA."""
    results: dict[str, tuple[bool, str]] = {}

    prop_lib = _confined_path(rootfs, "usr", "lib", "libmiio_prop.so")
    if prop_lib is not None and prop_lib.is_file():
        try:
            import mips_property_service

            raw_so = safeio.read_bytes_capped(prop_lib, 2 * 1024 * 1024, follow_symlinks=False) or b""
            info = mips_property_service.inspect_libmiio_prop_elf(raw_so) if raw_so else None
            results["prop"] = (bool(info), "elf ok" if info else "abi mismatch -> chroot fallback")
        except Exception as exc:
            results["prop"] = (False, type(exc).__name__)
    else:
        results["prop"] = (False, "vendor lib absent")

    try:
        import mips_hotdatasync

        ok, _spec, reason = mips_hotdatasync.probe_hotdatasync_compat(rootfs, data_root)
        results["hdsync"] = (bool(ok), str(reason))
    except Exception as exc:
        results["hdsync"] = (False, type(exc).__name__)

    try:
        import mips_central_service

        ok, _spec, reason = mips_central_service.probe_central_service_compat(rootfs, data_root)
        results["central"] = (bool(ok), str(reason))
    except Exception as exc:
        results["central"] = (False, type(exc).__name__)

    summary = " ".join(f"{k}={'ok' if ok else f'fallback({reason})'}" for k, (ok, reason) in results.items())
    log(f"post-OTA native compat: {summary}")
    return results


def process_once(
    data_root: Path,
    rootfs_dir: Path,
    external_dir: Path | None = None,
    say=None,
) -> str:
    """Process one pending `ota-apply.request` if present.

    Returns `'none'`, `'applied'`, or `'failed'`. `say` takes the log lines
    (default: log); watch_forever hands in a filter that drops repeats.
    """
    say = log if say is None else say
    ext = external_dir if external_dir is not None else (data_root / "external")
    req_path = ext / "ota-apply.request"
    if not req_path.exists() and not req_path.is_symlink():
        return "none"

    req_obj = ota_apply.read_request(req_path)
    if req_obj is None:
        say("invalid or unreadable ota-apply.request; removing")
        try:
            req_path.unlink()
        except OSError:
            pass
        return "failed"

    pkg_field = req_obj.get("package")
    if not isinstance(pkg_field, str) or not pkg_field.strip():
        say("ota-apply.request missing package string")
        return "failed"

    pkg_host = _resolve_data_package(pkg_field, data_root)
    if pkg_host is None:
        say(f"refused or missing OTA package: {pkg_field!r}")
        return "failed"

    try:
        say(f"applying {pkg_host.name} into {rootfs_dir}")
        apply_package_to_rootfs(pkg_host, rootfs_dir)
        invalidate_native_compat_caches(data_root)
        audit_native_pack_compat(rootfs_dir, data_root)
        ota_apply.consume_request(req_path, req_obj)
        log("OTA rootfs updated successfully")
        return "applied"
    except Exception as exc:
        say(f"OTA apply failed: {type(exc).__name__}: {exc}")
        return "failed"


def watch_forever(
    stop: threading.Event,
    data_root: Path,
    rootfs_dir: Path,
    external_dir: Path | None = None,
    on_applied=None,
) -> None:
    ext = external_dir if external_dir is not None else (data_root / "external")
    req = ext / "ota-apply.request"
    _cleanup_stale_ota_trees(rootfs_dir)
    log(f"watching {req} -> {rootfs_dir}")
    tracker = ota_common.RequestRetryTracker(_MAX_ATTEMPTS)
    said: set[str] = set()

    def say(msg: str) -> None:
        if msg not in said:
            said.add(msg)
            log(msg)

    while not stop.is_set():
        wait_s = _POLL_S
        if req.exists() or req.is_symlink():
            payload = ota_apply.read_request(req)
            key = ota_common.payload_key(payload)
            if key and key == tracker.given_up:
                stop.wait(_POLL_S)
                continue
            if key != tracker.failing:
                said.clear()
            if key:
                tracker.should_skip(payload)
            else:
                tracker.note_success()
            status = process_once(data_root, rootfs_dir, ext, say=say)
            if status == "applied":
                if callable(on_applied):
                    on_applied()
                else:
                    stop.set()
                return
            if status == "failed" and not key:
                tracker.note_success()
                wait_s = _FAIL_BACKOFF_S
            elif status == "failed":
                tracker.note_failure(
                    req,
                    key,
                    ota_apply.read_request,
                    rejected_name=_REJECTED_NAME,
                    log_fn=log,
                )
                wait_s = (
                    _POLL_S
                    if tracker.fails == 0
                    else min(_FAIL_BACKOFF_S * 2 ** (tracker.fails - 1), _MAX_BACKOFF_S)
                )
        else:
            tracker.note_success()
        stop.wait(wait_s)


def main(argv: list[str] | None = None) -> int:
    rc = runtime.argless(argv, "linux_ota_apply.py", USAGE)
    if rc is not None:
        return rc
    data_root = Path((os.environ.get("XH_DATA_DIR") or "/data").strip() or "/data")
    rootfs_dir = Path((os.environ.get("XH_MIOT_ROOTFS") or str(data_root / "miot_rootfs")).strip())
    ext_raw = (os.environ.get("EXTERNAL_DIR") or "").strip()
    ext_dir = Path(ext_raw) if ext_raw else (data_root / "external")
    stop = threading.Event()
    watch_forever(stop, data_root, rootfs_dir, ext_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
