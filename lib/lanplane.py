"""LAN-plane gates. The old hub.yaml invariants live here as switches.

Each gate is committed on or off individually. open_gate() is live only
when lan_plane.enabled and the per-feature key are both true; a closed
gate keeps its process on loopback.

  lan_plane.enabled            master gate
  lan_plane.<name>             per-feature gate
"""
from __future__ import annotations

import re

from hubconf import get, load

TRUE = {"1", "true", "yes", "on"}
FALSE = {"0", "false", "no", "off"}
_BOOL = TRUE | FALSE

# The per-feature gates, in the order hub.yaml documents them. state() reports
# every one of these whether or not hub.yaml can be read, so a row of the gate
# audit never disappears just because the file did.
GATES = ("miio_udp_54321", "mdns_miot_central", "miwifi_discovery",
         "allow_secondary", "allow_primary", "allow_production_identity",
         "mosquitto_18883", "cab_meshd_join", "cab_meshd_cap", "ble_mesh",
         "cloud_ot")

# lan_plane keys that configure a gate instead of being one: they hold an
# address or a label. Listed so a value that happens to read as a boolean
# (`miio_bind: off`) cannot turn one of them into a row of the audit.
_SETTINGS = frozenset({"enabled", "miio_bind", "mdns_instance",
                       "miwifi_hostname"})

# The two bounds on the one value in here that is prose rather than a switch.
# Same character class as luci/luci_shim.py _LOG_CTRL_RE, lan/miio_lan.py and
# lib/identity_store.py, and the same pair of bounds scripts/peers.py puts on
# local.priority before reporting it. See risk().
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
MAX_RISK_CHARS = 160

# What a gate may be called. Same shape and the same reason as
# luci/luci_shim.py _ROMVERSION_RE: a hand-edited short identifier that is
# printed, so the grammar is an allow-list with its length bound in it.
# The longest name this repo documents is allow_production_identity (25), so
# MAX_GATE_NAME leaves room for a longer one without leaving room for a
# hub.yaml-sized one. See gate_names().
MAX_GATE_NAME = 48
# Matched with fullmatch(), never match(): Python's `$` also matches just before
# a newline that ends the string, so `.match()` accepted a name one character
# outside the charset this pattern exists to hold it to -- and the character it
# accepted is a line ending, in a name that is printed into a table by
# scripts/lan.sh and into a line of `k=v` pairs by scripts/status.sh. hubconf
# splits hub.yaml into lines before it splits a line on ":", so no key it
# produces can carry one, which is why nothing shipped broken here; the same
# grammar in lib/identity_store.py _uci_safe() is where it did.
_GATE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,%d}$"
                           % (MAX_GATE_NAME - 1))


def flag(name: str, default: bool = False) -> bool:
    raw = get(f"lan_plane.{name}", "").strip().lower()
    if not raw:
        return default
    return raw in TRUE


def enabled() -> bool:
    return flag("enabled")


def lan_wanted(armed: bool) -> bool:
    """Start flag AND a readable lan_plane.enabled. Isolated from advertise_ip.

    Missing or unreadable hub.yaml is enabled()=False (fail closed), so a
    leftover lan-armed file cannot keep the LAN child up. Publishable LAN IP
    (miio_info.advertise_ip) is a different question and must not decide this.
    """
    return bool(armed) and enabled()


def open_gate(name: str) -> bool:
    """A feature is live only when the master gate and its own key are on."""
    return enabled() and flag(name)


def bind_addr(name: str, key: str = "miio_bind") -> str:
    """LAN address when the gate is open, loopback otherwise."""
    if not open_gate(name):
        return "127.0.0.1"
    return get(f"lan_plane.{key}", "127.0.0.1").strip() or "127.0.0.1"


def why_closed(name: str) -> str:
    if not enabled():
        return "lan_plane.enabled is false in hub.yaml"
    if not flag(name):
        return f"lan_plane.{name} is false in hub.yaml"
    return ""


def risk(name: str) -> str:
    """What lan_plane_risk.<name> says the gate costs, bounded for a report.

    This is the only value lanplane hands back as prose, and it is handed
    straight to a terminal: scripts/lan.sh prints `  <- {risk(k)}` after the
    row of the gate audit for every gate that is ON. It was returned exactly as
    hub.yaml spelled it, and hub.yaml is hand-edited, so the note carried
    whatever was typed there:

      * a control character. hubconf's parser cannot produce a value with a
        newline in it (it splits the file into lines first), but every other
        control character survives — and \\x1b is the one that matters, because
        `lan_plane_risk.miio_udp_54321: \\x1b[2J...` clears the screen and
        rewrites the rest of the table an operator is reading to decide
        whether this box is armed. A report is the wrong place to replay an
        escape sequence, which is why the same class is stripped from every
        other string this repo prints on somebody's behalf;
      * any length. hub.yaml is capped at MAX_HUB_BYTES, so a single note of
        four thousand characters is a legal file and was four thousand
        characters of one table row.

    Same two bounds, same order and the same reason as scripts/peers.py
    _local_priority(): "hub.yaml is hand-edited, and a report is not a place to
    paste a newline or five thousand characters of it back at a caller." The
    ellipsis is there so a clamped note reads as clamped rather than as the
    whole of what the file said. An absent key is still "".
    """
    text = _CTRL_RE.sub("", get(f"lan_plane_risk.{name}", "")).strip()
    if len(text) > MAX_RISK_CHARS:
        return text[:MAX_RISK_CHARS] + "..."
    return text


def gate_names() -> tuple[str, ...]:
    """GATES, then every other boolean gate hub.yaml names. Never raises.

    `xh lan status` prints one line per entry of state() and nothing else — it
    is the command that answers "what is armed on this box", and scripts/lan.sh
    reads the `<- risk` note off the same rows. The list of names was written
    out here, so a gate added to hub.yaml was honoured by open_gate()
    everywhere in the tree while being absent from the audit: an operator who
    set it to true saw the same all-off table as before, and the risk line that
    only prints for an ON row never printed either. A gate that is live must
    not be invisible in the one place that enumerates them.

    Only values that are booleans count, because lan_plane also carries
    miio_bind, mdns_instance and miwifi_hostname — settings of a gate rather
    than gates, and printing an address as `off` would be its own wrong answer.

    Discovered names come last and are sorted, so the table keeps the order
    hub.yaml explains it in and grows only at the bottom.

    A discovered name has to parse as a gate name (_GATE_NAME_RE) before it
    becomes a row, because the name goes to a terminal exactly the way risk()
    does — one field to its left in the same table — and it was the field that
    was not bounded. hub.yaml keys are whatever was typed: hubconf splits the
    file into lines and then on the first ":", so a key can hold any character
    except a line ending and ":", at any length up to MAX_HUB_BYTES. That cost
    the two reports that print these names:

      * an escape sequence. `lan_plane.\\x1b[2Jwifi_ap_takeover: true` is a
        legal key, and scripts/lan.sh prints it as `lan_plane.{k:<18}` — so
        the gate table clears the screen and redraws itself while an operator
        is reading it to decide whether this box is armed. risk() strips this
        class for that reason and says so; the name beside it did not;
      * a space. scripts/status.sh prints the whole audit as one line of
        `k=v` pairs joined by spaces, so a key written `wifi ap: true` arrived
        as two fields and anything parsing that line read a gate named
        `wifi` and a bare word `ap=1`;
      * any length. A 900-character key is a legal line of a legal hub.yaml
        and was 900 characters of one `{k:<18}` column, which takes the
        alignment out of every other row in the table.

    Dropped rather than sanitised, because the value in the row has to keep
    telling the truth. state() looks each name back up through open_gate(), so
    a name rewritten here would miss the key it came from and report an armed
    gate as `off` — the exact failure this function exists to prevent, just
    reached from the other side. Dropping is safe in a way sanitising is not:
    every open_gate() caller in the tree passes a literal ASCII identifier
    (lan/miio_lan.py GATE, lan/mdns_advertise.py GATE and MIWIFI_GATE,
    lib/mesh_role.py and mesh/backends/xiaomi_cab.py JOIN_GATE, the four in
    scripts/up.sh, "allow_production_identity" in lib/identity_store.py), and
    scripts/lib.sh xh_gate_open is called with literals too — so a key outside
    this grammar is not a gate any gate check in this repo can ask for, and
    listing it added a row nothing reads.
    """
    try:
        section = load().get("lan_plane", {})
        extra = sorted(
            name for name, value in section.items()
            if name not in _SETTINGS and name not in GATES
            and isinstance(name, str) and _GATE_NAME_RE.fullmatch(name)
            and isinstance(value, str) and value.strip().lower() in _BOOL
        )
    except Exception:  # noqa: BLE001 - an audit must still list what it knows
        return GATES
    return GATES + tuple(extra)


def state() -> dict:
    return {"enabled": enabled(),
            **{n: open_gate(n) for n in gate_names()}}
