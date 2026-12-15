# shellcheck shell=sh
# Shared by scripts/*. Source only. ROOT must be set by the caller.

# Explicit ASCII character sets (avoid locale collation ranges like [0-9] under bash).
XH_DIGITS='0123456789'
XH_HOSTCHARS='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-'
XH_HEXCOLON='0123456789abcdefABCDEF:.'

# Comma-separated UTF-8 bytes for all 29 codepoints stripped by Python str.strip(), in codepoint order.
XH_SPACE="$(printf '\011,\012,\013,\014,\015,\034,\035,\036,\037,\040,\302\205,\302\240,\341\232\200,\342\200\200,\342\200\201,\342\200\202,\342\200\203,\342\200\204,\342\200\205,\342\200\206,\342\200\207,\342\200\210,\342\200\211,\342\200\212,\342\200\250,\342\200\251,\342\200\257,\342\201\237,\343\200\200,')"

xh_py() {
  python3 "$ROOT/lib/hubconf.py" "$@"
}

# Preflight python3; exit with $3 (default 127) and optional detail $2.
xh_need_python3() {  # $1=prefix, $2=detail, $3=exit_code
  command -v python3 >/dev/null 2>&1 && return 0
  echo "$1: python3 not found on PATH" >&2
  [ -z "${2:-}" ] || echo "$1: $2" >&2
  exit "${3:-127}"
}

# Trim leading/trailing $XH_SPACE from $1 into $xh_trimmed without subshells.
xh_trim() {  # $1 = raw value; result in $xh_trimmed
  xh_trimmed="${1:-}"
  while :; do
    _xt_prev="$xh_trimmed"
    _xt_rest="$XH_SPACE"
    while [ -n "$_xt_rest" ]; do
      _xt_c="${_xt_rest%%,*}"
      _xt_rest="${_xt_rest#*,}"
      [ -n "$xh_trimmed" ] || break
      case "$xh_trimmed" in
        "$_xt_c"*) xh_trimmed="${xh_trimmed#"$_xt_c"}" ;;
      esac
      case "$xh_trimmed" in
        *"$_xt_c") xh_trimmed="${xh_trimmed%"$_xt_c"}" ;;
      esac
    done
    [ "$xh_trimmed" != "$_xt_prev" ] || break
  done
}

# Read hub.yaml key $1, falling back to $2 when absent or blank; preserves xh_py exit code.
xh_hub_named() {  # $1 = dotted key, $2 = documented default
  _xhn_rc=0
  _xhn_val="$(xh_py "$1" "$2")" || _xhn_rc=$?
  [ -n "$_xhn_val" ] || _xhn_val="$2"
  printf '%s\n' "$_xhn_val"
  return "$_xhn_rc"
}

xh_prod_mdns_instance() {
  xh_hub_named production.mdns_instance xiaomi-gateway-hub1-0001
}

_xh_mdns_attr() {
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -c 'import sys; sys.path.insert(0, sys.argv[1] + "/lan"); import mdns_advertise; print(getattr(mdns_advertise, sys.argv[2])())' "$ROOT" "$1"
}

# Sanitized local _miot-central instance name (empty if withheld by collision guard).
xh_local_mdns_instance() {
  _xh_mdns_attr instance_name
}

# Resolved MiWiFi-{HW}-srv hostname from lan/mdns_advertise.py.
xh_local_miwifi_hostname() {
  _xh_mdns_attr miwifi_hostname
}

# Return 0 if $1 is treated as loopback by lan/miio_probe.py.
xh_probe_loopback() {  # $1 = target
  [ -n "${1:-}" ] || return 1
  command -v python3 >/dev/null 2>&1 || return 1
  XH_PROBE_TARGET="$1" python3 -c '
import os, sys
sys.path.insert(0, sys.argv[1] + "/lan")
import miio_probe
sys.exit(0 if miio_probe.loopback_target(os.environ.get("XH_PROBE_TARGET", "")) else 1)
' "$ROOT" >/dev/null 2>&1
}

# Production gateway host for display/refusal guards (falls back when blank).
xh_prod_host() {
  xh_hub_named production.host 192.168.1.202
}

# Validate TCP port (ASCII digits 1..65535, max 5 chars), else print $2 and return 1.
xh_port() {  # $1 = raw value, $2 = fallback (may be empty)
  xh_trim "${1:-}"
  _xp_val="$xh_trimmed"
  case "$_xp_val" in
    ''|*[!$XH_DIGITS]*) printf '%s' "${2:-}"; return 1 ;;
  esac
  if [ "${#_xp_val}" -gt 5 ]; then
    printf '%s' "${2:-}"
    return 1
  fi
  while [ "${#_xp_val}" -gt 1 ] && [ "${_xp_val#0}" != "$_xp_val" ]; do
    _xp_val="${_xp_val#0}"
  done
  if [ "$_xp_val" -lt 1 ] || [ "$_xp_val" -gt 65535 ]; then
    printf '%s' "${2:-}"
    return 1
  fi
  printf '%s' "$_xp_val"
}

# Resolve sanitized local.luci_port (default 18088) without requiring python3.
xh_luci_port() {
  _xlp=18088
  if command -v python3 >/dev/null 2>&1; then
    _xlp="$(xh_py local.luci_port 18088 2>/dev/null || echo 18088)"
  fi
  xh_port "$_xlp" 18088 || true
}

# Validate bare hostname/IPv4 (<=253 chars) or [IPv6] literal (2..45 chars), else print $2 and return 1.
xh_host() {  # $1 = raw value, $2 = fallback (may be empty)
  xh_trim "${1:-}"
  _xh_val="$xh_trimmed"
  case "$_xh_val" in
    "["*"]")
      _xh_v6="${_xh_val#\[}"
      _xh_v6="${_xh_v6%\]}"
      case "$_xh_v6" in
        *[!$XH_HEXCOLON]*) printf '%s' "${2:-}"; return 1 ;;
      esac
      if [ "${#_xh_v6}" -lt 2 ] || [ "${#_xh_v6}" -gt 45 ]; then
        printf '%s' "${2:-}"
        return 1
      fi
      ;;
    ''|-*|*[!$XH_HOSTCHARS]*)
      printf '%s' "${2:-}"; return 1
      ;;
    *)
      if [ "${#_xh_val}" -gt 253 ]; then
        printf '%s' "${2:-}"; return 1
      fi
      ;;
  esac
  printf '%s' "$_xh_val"
}

# Validate canonical unicast IPv4 literal (first octet 1..223, no leading zeros), else $2 and return 1.
xh_ipv4() {  # $1 = raw value, $2 = fallback (may be empty)
  xh_trim "${1:-}"
  _xi_val="$xh_trimmed"
  case "$_xi_val" in
    ''|*[!$XH_DIGITS.]*|.*|*.|*..*) printf '%s' "${2:-}"; return 1 ;;
  esac
  _xi_rest="$_xi_val"
  _xi_n=0
  _xi_first=0
  while [ -n "$_xi_rest" ]; do
    _xi_n=$((_xi_n + 1))
    if [ "$_xi_n" -gt 4 ]; then
      printf '%s' "${2:-}"
      return 1
    fi
    case "$_xi_rest" in
      *.*) _xi_oct="${_xi_rest%%.*}"; _xi_rest="${_xi_rest#*.}" ;;
      *) _xi_oct="$_xi_rest"; _xi_rest="" ;;
    esac
    case "$_xi_oct" in
      ''|????*|0?*) printf '%s' "${2:-}"; return 1 ;;
    esac
    if [ "$_xi_oct" -gt 255 ]; then
      printf '%s' "${2:-}"
      return 1
    fi
    if [ "$_xi_n" = 1 ]; then
      _xi_first="$_xi_oct"
    fi
  done
  if [ "$_xi_n" != 4 ] || [ "$_xi_first" -lt 1 ] || [ "$_xi_first" -gt 223 ]; then
    printf '%s' "${2:-}"
    return 1
  fi
  printf '%s' "$_xi_val"
}

XH_DEFAULT_OT_PORTS='54322 54323'

# Space-separated OT ports from hub.yaml local.ot_ports (never empty).
xh_ot_ports() {
  _xot_raw="$(xh_py local.ot_ports '' 2>/dev/null || printf '')"
  _xot_out=""
  while [ -n "$_xot_raw" ]; do
    case "$_xot_raw" in
      *,*) _xot_tok="${_xot_raw%%,*}"; _xot_raw="${_xot_raw#*,}" ;;
      *) _xot_tok="$_xot_raw"; _xot_raw="" ;;
    esac
    _xot_p="$(xh_port "$_xot_tok" '' || true)"
    [ -n "$_xot_p" ] || continue
    case " $_xot_out " in
      *" $_xot_p "*) continue ;;
    esac
    _xot_out="$_xot_out $_xot_p"
  done
  [ -n "$_xot_out" ] || _xot_out=" $XH_DEFAULT_OT_PORTS"
  printf '%s' "${_xot_out# }"
}

# Print preferred NIC tool ('ifconfig' or 'ip'), or return 1 if neither exists.
xh_net_tool() {
  if command -v ifconfig >/dev/null 2>&1; then
    printf 'ifconfig'
  elif command -v ip >/dev/null 2>&1; then
    printf 'ip'
  else
    return 1
  fi
}

# Print interface name holding IPv4 address $1 using tool $2 (optional), or return 1 if no tool.
xh_iface_holding() {  # $1 = canonical IPv4 literal, $2 = tool (optional)
  [ -n "${1:-}" ] || return 1
  _xif_tool="${2:-}"
  [ -n "$_xif_tool" ] || _xif_tool="$(xh_net_tool)" || return 1
  if [ "$_xif_tool" = ifconfig ]; then
    ifconfig -a 2>/dev/null | awk -v ip="$1" '
      /^[^\t ]/ { name=$1; sub(":$", "", name) }
      $1 == "inet" && $2 == ip { print name; exit }
    '
  else
    ip -4 -o addr show 2>/dev/null | awk -v ip="$1" '
      {
        name = $2; sub(":$", "", name)
        for (i = 3; i < NF; i++)
          if ($i == "inet") { split($(i + 1), a, "/"); if (a[1] == ip) { print name; exit } }
      }
    '
  fi
}

# Live CAP election priority (matches scripts/peers.py PRIMARY_PRIORITY).
XH_PRIMARY_PRIORITY='192.0.0'

# Parse dotted numeric priority (up to 4 fields, max 5 ASCII digits each) as space-separated fields.
xh_priority_fields() {  # $1 = raw value
  xh_trim "${1:-}"
  _xpf_rest="$xh_trimmed"
  case "$_xpf_rest" in
    ''|*[!$XH_DIGITS.]*|.*|*.|*..*) return 1 ;;
  esac
  _xpf_n=0
  _xpf_out=""
  while :; do
    case "$_xpf_rest" in
      *.*) _xpf_f="${_xpf_rest%%.*}"; _xpf_rest="${_xpf_rest#*.}" ;;
      *) _xpf_f="$_xpf_rest"; _xpf_rest="" ;;
    esac
    [ "${#_xpf_f}" -le 5 ] || return 1
    _xpf_n=$((_xpf_n + 1))
    [ "$_xpf_n" -le 4 ] || return 1
    _xpf_out="$_xpf_out $_xpf_f"
    [ -n "$_xpf_rest" ] || break
  done
  printf '%s' "${_xpf_out# }"
}

# Compare priority $1 against $2 (tuple order): prints lower, equal, higher, or unknown (return 1).
xh_priority_cmp() {  # $1 = local, $2 = primary
  _xpc_a="$(xh_priority_fields "${1:-}")" || { printf 'unknown\n'; return 1; }
  _xpc_b="$(xh_priority_fields "${2:-}")" || { printf 'unknown\n'; return 1; }
  while [ -n "$_xpc_a" ] || [ -n "$_xpc_b" ]; do
    if [ -z "$_xpc_a" ]; then printf 'lower\n'; return 0; fi
    if [ -z "$_xpc_b" ]; then printf 'higher\n'; return 0; fi
    _xpc_x="${_xpc_a%% *}"
    case "$_xpc_a" in *' '*) _xpc_a="${_xpc_a#* }" ;; *) _xpc_a="" ;; esac
    _xpc_y="${_xpc_b%% *}"
    case "$_xpc_b" in *' '*) _xpc_b="${_xpc_b#* }" ;; *) _xpc_b="" ;; esac
    if [ "$_xpc_x" -lt "$_xpc_y" ]; then printf 'lower\n'; return 0; fi
    if [ "$_xpc_x" -gt "$_xpc_y" ]; then printf 'higher\n'; return 0; fi
  done
  printf 'equal\n'
}

# Production DID for display/refusal guards (falls back when blank).
xh_prod_did() {
  xh_hub_named production.did 100000001
}

# Read public field $2 from dinfo.json $1 as UTF-8 bytes; missing/invalid files exit 0 empty, write failures exit 1.
xh_dinfo_field() {  # $1 = path to dinfo.json, $2 = field name
  [ -n "${1:-}" ] && [ -f "$1" ] && [ ! -h "$1" ] || return 0
  XH_DINFO_PATH="$1" XH_DINFO_FIELD="$2" python3 - <<'PY'
import json, os, stat, sys
MAX_BYTES = 64 * 1024
try:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(os.environ["XH_DINFO_PATH"], flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SystemExit(0)
        chunks = []
        total = 0
        while total <= MAX_BYTES:
            chunk = os.read(fd, min(65536, MAX_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > MAX_BYTES:
        raise SystemExit(0)
    doc = json.loads(raw.decode("utf-8"))
    value = doc.get(os.environ["XH_DINFO_FIELD"]) if isinstance(doc, dict) else None
except SystemExit:
    raise
except Exception:
    raise SystemExit(0)
text = "{}".format(value) if value else ""
try:
    sys.stdout.buffer.write(text.encode("utf-8") + b"\n")
    sys.stdout.buffer.flush()
except Exception:
    raise SystemExit(1)
PY
}

xh_dinfo_did() {  # $1 = path to dinfo.json
  xh_dinfo_field "${1:-}" did
}

xh_dinfo_source_host() {  # $1 = path to dinfo.json
  xh_dinfo_field "${1:-}" source_host
}

xh_dinfo_mac() {  # $1 = path to dinfo.json
  xh_dinfo_field "${1:-}" mac
}

# Fail closed (exit 3) if DID, host, MAC, or hostname matches production unless allow=1.
xh_refuse_production() {  # $1=did $2=host $3=allow(0/1) $4=mac $5=displayName $6=routername
  [ "${3:-0}" = 1 ] && return 0
  _xrp_rc=0
  XH_ROOT="$ROOT" XH_RP_DID="${1:-}" XH_RP_HOST="${2:-}" XH_RP_MAC="${4:-}" \
    XH_RP_DISPLAY="${5:-}" XH_RP_ROUTERNAME="${6:-}" python3 - <<'PY' || _xrp_rc=$?
import os, sys
sys.path.insert(0, os.path.join(os.environ["XH_ROOT"], "lib"))
hint = " (set the relevant --allow flag to override)"


def _passed(name):
    return os.fsencode(os.environ.get(name, "")).decode("utf-8", "replace")


try:
    import identity_store as store
    did, host, mac = _passed("XH_RP_DID"), _passed("XH_RP_HOST"), _passed("XH_RP_MAC")
    display, routername = _passed("XH_RP_DISPLAY"), _passed("XH_RP_ROUTERNAME")
    if store.is_production_did(did):
        sys.stderr.write(f"refusing production DID {store.production_did()}{hint}\n")
        raise SystemExit(3)
    if store.is_production_host(host):
        sys.stderr.write(f"refusing production host {store.production_host()}{hint}\n")
        raise SystemExit(3)
    if store.is_production_mac(mac):
        sys.stderr.write(f"refusing production MAC {store.production_mac()}{hint}\n")
        raise SystemExit(3)
    if store.is_production_hostname(display) or store.is_production_hostname(routername):
        sys.stderr.write(f"refusing production hostname {store.production_hostname()}{hint}\n")
        raise SystemExit(3)
except SystemExit:
    raise
except Exception as exc:
    sys.stderr.write(
        f"cannot check the identity against production ({type(exc).__name__}: {exc});"
        f" refusing{hint}\n"
    )
    raise SystemExit(3) from None
raise SystemExit(0)
PY
  [ "$_xrp_rc" = 0 ] && return 0
  if [ "$_xrp_rc" != 3 ]; then
    echo "cannot run the production identity check (python3 exit $_xrp_rc); refusing" >&2
  fi
  return 3
}

# Return 0 when XH_OFFLINE or any named scoped env var is truthy (1/true/yes/on, trimmed).
xh_offline() {  # [extra env var names...]
  for _xo_name in XH_OFFLINE "$@"; do
    case "$_xo_name" in
      '' | [!A-Za-z_]* | *[!A-Za-z0-9_]*) continue ;;
    esac
    eval "_xo_val=\${$_xo_name:-}"
    xh_trim "$_xo_val"
    _xo_val="$xh_trimmed"
    case "$_xo_val" in
      1|[Tt][Rr][Uu][Ee]|[Yy][Ee][Ss]|[Oo][Nn]) return 0 ;;
    esac
  done
  return 1
}

# Check lan_plane.enabled: 0=open, 1=closed, 2=unreadable (missing python3/lanplane).
xh_lan_enabled() {
  command -v python3 >/dev/null 2>&1 || return 2
  XH_ROOT="$ROOT" python3 - <<'PY'
import os, sys
try:
    sys.path.insert(0, os.path.join(os.environ["XH_ROOT"], "lib"))
    import lanplane
    _open = lanplane.enabled()
except BaseException:
    raise SystemExit(2)
raise SystemExit(0 if _open else 1)
PY
}

# Check specific lan_plane gate $1 (master gate AND key): 0=open, 1=closed, 2=unreadable.
xh_gate_open() {  # $1 = gate name
  command -v python3 >/dev/null 2>&1 || return 2
  XH_ROOT="$ROOT" XH_GATE="${1:?gate name required}" python3 - <<'PY'
import os, sys
try:
    sys.path.insert(0, os.path.join(os.environ["XH_ROOT"], "lib"))
    import lanplane
    _open = lanplane.open_gate(os.environ["XH_GATE"])
except BaseException:
    raise SystemExit(2)
raise SystemExit(0 if _open else 1)
PY
}

xh_lan_armed_path() {
  printf '%s\n' "${XH_LAN_ARMED:-$ROOT/data/local/lan-armed}"
}

# Sync public hub.yaml to data/local/hub.yaml fallback for container directory binds.
xh_sync_hub_fallback() {
  mkdir -p "$ROOT/data/local" || return 0
  _xh_hub_src="$ROOT/hub.yaml"
  _xh_hub_dst="$ROOT/data/local/hub.yaml"
  [ -f "$_xh_hub_src" ] && [ -r "$_xh_hub_src" ] || return 0
  _xh_hub_tmp="$_xh_hub_dst.tmp.$$"
  if cat <"$_xh_hub_src" >"$_xh_hub_tmp" && mv "$_xh_hub_tmp" "$_xh_hub_dst"; then
    return 0
  fi
  rm -f "$_xh_hub_tmp"
  return 0
}

xh_lan_gate_reason() {  # $1 = status from xh_lan_enabled
  if [ "${1:-2}" = 1 ]; then
    printf 'lan_plane.enabled is false in hub.yaml'
  else
    printf 'lan_plane.enabled could not be read (no python3, or lib/lanplane.py is missing)'
  fi
}

# Read positive PID (<=20 ASCII digits) from non-symlink pidfile $1 into $xh_pid.
xh_read_pidfile() {
  xh_pid=""
  _xrp_pf="${1:?}"
  if [ -h "$_xrp_pf" ]; then
    rm -f "$_xrp_pf"
    return 0
  fi
  [ -f "$_xrp_pf" ] || return 0
  IFS= read -r xh_pid 2>/dev/null <"$_xrp_pf" || :
  case "$xh_pid" in
    '' | 0* | *[!$XH_DIGITS]*) xh_pid="" ;;
  esac
  if [ "${#xh_pid}" -gt 20 ]; then
    xh_pid=""
  fi
}

xh_stop_pidfile() {
  _xsp_pf="${1:?}"
  [ -f "$_xsp_pf" ] || [ -h "$_xsp_pf" ] || return 0
  _xsp_match="${2:-}"
  _xsp_kill9="${3:-0}"
  xh_read_pidfile "$_xsp_pf"
  if [ -n "$xh_pid" ] && kill -0 "$xh_pid" 2>/dev/null; then
    _xsp_ok=1
    if [ -n "$_xsp_match" ]; then
      _xsp_cmd="$(ps -p "$xh_pid" -o command= 2>/dev/null || true)"
      case "$_xsp_cmd" in
        *"$_xsp_match"*) _xsp_ok=1 ;;
        *) _xsp_ok=0 ;;
      esac
    fi
    if [ "$_xsp_ok" = "1" ]; then
      kill -TERM "$xh_pid" 2>/dev/null || true
      if [ "$_xsp_kill9" = "1" ]; then
        _xsp_i=0
        while [ "$_xsp_i" -lt 20 ] && kill -0 "$xh_pid" 2>/dev/null; do
          _xsp_i=$((_xsp_i + 1))
          sleep 0.1
        done
        kill -9 "$xh_pid" 2>/dev/null || true
      fi
    fi
  fi
  [ -f "$_xsp_pf" ] && rm -f "$_xsp_pf" || true
}

xh_write_role_policy() {
  _xwrp_dst="${1:-$ROOT/data/local/role-policy}"
  _xwrp_tmp="${_xwrp_dst%/*}/.role-policy.tmp.$$"
  trap 'rm -f "$_xwrp_tmp"; exit 129' HUP
  trap 'rm -f "$_xwrp_tmp"; exit 130' INT
  trap 'rm -f "$_xwrp_tmp"; exit 131' QUIT
  trap 'rm -f "$_xwrp_tmp"; exit 143' TERM
  trap 'rm -f "$_xwrp_tmp"' EXIT
  XH_ROOT="$ROOT" python3 - >"$_xwrp_tmp" <<'PY'
import os, re, sys
sys.path.insert(0, os.path.join(os.environ["XH_ROOT"], "lib"))
import hubconf, lanplane

def clean(v):
    return re.sub(r"[^A-Za-z0-9._:-]", "", str(v))

def is_did(v):
    return bool(v) and v.isascii() and v.isdigit()

def refuse_target(dotted, fallback, numeric=False):
    val = clean(hubconf.get(dotted, fallback))
    if numeric and not is_did(val):
        val = ""
    return val if val else clean(fallback)

print(f"PROD_DID={refuse_target('production.did', '100000001', numeric=True)}")
print(f"PROD_HOST={refuse_target('production.host', '192.168.1.202')}")
for gate, name in (
    ("allow_secondary", "ALLOW_SECONDARY"),
    ("allow_primary", "ALLOW_PRIMARY"),
    ("mosquitto_18883", "MQTT_LAN"),
    ("ble_mesh", "BLE_MESH"),
):
    print(f"{name}={1 if lanplane.open_gate(gate) else 0}")
PY
  mv "$_xwrp_tmp" "$_xwrp_dst"
  trap - HUP INT QUIT TERM EXIT
}

# Disarm LAN flag, signal sidecar/shim, and remove retired LAN container names.
xh_stop_lan() {
  rm -f "$(xh_lan_armed_path)" >/dev/null 2>&1 || true
  docker kill -s USR1 xiaomihub_sidecar >/dev/null 2>&1 || true
  docker kill -s USR1 xiaomihub_luci_shim >/dev/null 2>&1 || true
  docker rm -f xiaomihub_lan xiaomihub_miio_lan xiaomihub_mdns >/dev/null 2>&1 || true
}
