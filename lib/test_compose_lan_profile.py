"""Offline guard: docker-compose.yml has no lan_plane and no compose profile lan.

Reads docker-compose.yml as text only — never invokes docker/compose — and
checks that:
  * there is no lan_plane service and no `profiles: ["lan"]` on any unit,
  * the default service set (services with no `profiles:` key, i.e. what a
    plain `docker compose up -d` starts) is sidecar, ot_host, miot_central,
    xh_lan_nat, and does not include xh_vendor, cloud_ot or a separate
    central_link / luci_shim / observer unit; xh_vendor stays in the file
    behind compose profile xh_vendor, ot_host is its own unit (miot_central
    netns, not sidecar / cloud_ot / miot_central),
  * sidecar's entrypoint is the supervisor (luci/run.py), it mounts ./lan so
    LAN workers import, LUCI_BIND/LUCI_PORT keep the loopback default, and the
    three env keys the retired lan_plane unit carried ride on it instead,
  * no service in that default set *references* a profiled one — see
    ComposeProfileReferenceTests, which is the half a `profiles:` key alone
    does not cover, and
  * no script in the tree composes a command that would start a profiled
    service anyway — see ComposeStartCommandTests, which is the half the
    compose file cannot answer at all.

Uses a minimal indentation-based parser so the suite has no PyYAML
dependency; when PyYAML happens to be installed the same assertions are
cross-checked against yaml.safe_load. Asks git for the file list, which is the
one process this module starts.
"""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"

# The label every service carries, and the two planes it may name. `local` is
# every unit that runs on this box — the LAN workers included, since they are
# lan/run.py's children inside sidecar and so inherit its label — and
# `cloud_ot` is the one that bridges out to ot.io.mi.com. `lan` names neither:
# it went out with the lan_plane service, and scripts/lan.sh selects the LAN
# container by container_name now rather than by this label.
PLANE_LABEL = "xiaomihub.plane"
PLANES = ("local", "cloud_ot")
RETIRED_PLANE = "lan"
RETIRED_PROFILE = "lan"
RETIRED_SERVICE = "lan_plane"


def _service_block(text, name):
    """Body of a top-level compose service, or '' if the key is absent."""
    lines = text.splitlines()
    start = None
    for idx, line in enumerate(lines):
        if line == f"  {name}:":
            start = idx
            break
    if start is None:
        return ""
    end = len(lines)
    for idx in range(start + 1, len(lines)):
        raw = lines[idx]
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 2 and raw.rstrip().endswith(":"):
            end = idx
            break
        if indent == 0 and not raw.lstrip().startswith("#"):
            end = idx
            break
    return "\n".join(lines[start:end])


def _parse_services(text):
    """Return {service_name: {"profiles": [...] or None}} from compose text."""
    services = {}
    in_services = False
    current = None
    lines = text.splitlines()
    for idx, raw in enumerate(lines):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            in_services = stripped == "services:"
            current = None
            continue
        if not in_services:
            continue
        if indent == 2 and stripped.endswith(":"):
            current = stripped[:-1]
            services[current] = {"profiles": None}
            continue
        if current is None or indent != 4:
            continue
        m = re.fullmatch(r"profiles:\s*(.*?)\s*(?:#.*)?$", stripped)
        if not m:
            continue
        value = m.group(1)
        if value:
            inner = value.strip()
            if not (inner.startswith("[") and inner.endswith("]")):
                raise AssertionError(
                    "unsupported profiles value for %s: %r" % (current, value)
                )
            items = [
                item.strip().strip("\"'")
                for item in inner[1:-1].split(",")
                if item.strip()
            ]
            services[current]["profiles"] = items
        else:
            items = []
            for follow in lines[idx + 1 :]:
                fstripped = follow.strip()
                if not fstripped or fstripped.startswith("#"):
                    continue
                findent = len(follow) - len(follow.lstrip(" "))
                if findent <= 4 or not fstripped.startswith("- "):
                    break
                items.append(fstripped[2:].strip().strip("\"'"))
            services[current]["profiles"] = items
    return services


def _unquote(text):
    text = text.strip()
    if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _inline_list(value):
    """`[a, b]` as a list of strings, or None when `value` is not one."""
    if value.startswith("[") and value.endswith("]"):
        return [_unquote(item) for item in value[1:-1].split(",") if item.strip()]
    return None


def _strip_comment(value):
    """`value` without a trailing ` # ...`. Left alone when it is quoted."""
    if '"' in value or "'" in value:
        return value
    return value.split(" #", 1)[0].rstrip()


# The service keys that decide whether something starts, and which other
# service starts with it. Nothing else is read, so this stays a reader for one
# question rather than a second YAML implementation.
_REF_KEYS = (
    "profiles", "depends_on", "network_mode", "links", "volumes_from",
    "extends", "labels",
)


def _parse_refs(text):
    """{service: {key: str | list | dict}} for _REF_KEYS, from compose text.

    The same indentation subset _parse_services() reads, over a few more keys
    and both spellings of each: a value on the key's own line (scalar or an
    inline `[a, b]`), a `- item` sequence under it, or a `k: v` mapping under
    it. `depends_on` and `labels` are each written both ways in the wild, so a
    reader that only understood one of them would pass by not looking.
    """
    services = {}
    lines = text.splitlines()
    in_services = False
    current = None
    for idx, raw in enumerate(lines):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            in_services = stripped == "services:"
            current = None
            continue
        if not in_services:
            continue
        if indent == 2 and stripped.endswith(":"):
            current = stripped[:-1].strip()
            services[current] = {}
            continue
        if current is None or indent != 4:
            continue
        key, sep, rest = stripped.partition(":")
        if not sep:
            continue
        key = key.strip()
        if key not in _REF_KEYS:
            continue
        value = _strip_comment(rest.strip())
        if value:
            items = _inline_list(value)
            services[current][key] = items if items is not None \
                else _unquote(value)
            continue
        seq, mapping = [], {}
        for follow in lines[idx + 1:]:
            fstripped = follow.strip()
            if not fstripped or fstripped.startswith("#"):
                continue
            if len(follow) - len(follow.lstrip(" ")) <= indent:
                break
            if fstripped.startswith("- "):
                seq.append(_unquote(_strip_comment(fstripped[2:])))
            else:
                sub, subsep, subval = fstripped.partition(":")
                if not subsep:
                    break
                mapping[sub.strip()] = _unquote(_strip_comment(subval.strip()))
        services[current][key] = seq if seq else mapping
    return services


def _references(spec):
    """Every other service `spec` names, in each form Compose resolves.

    The compose spec lists these together for one reason: each is a reference
    that has to be satisfied for the referring service to start, so each is a
    way for a profiled service to be started by something that is not.
    `depends_on` is the mapping or the sequence form; `links` and
    `volumes_from` take `name` or `name:alias`; `network_mode` takes
    `service:name`, which this file already uses for ot_host.
    """
    out = set()
    for key in ("depends_on", "links", "volumes_from"):
        value = spec.get(key)
        if isinstance(value, dict):
            out.update(value)
        elif isinstance(value, list):
            out.update(item.split(":", 1)[0].strip() for item in value)
    mode = spec.get("network_mode")
    if isinstance(mode, str) and mode.startswith("service:"):
        out.add(mode.split(":", 1)[1].strip())
    extends = spec.get("extends")
    if isinstance(extends, dict):
        out.add(str(extends.get("service", "")).strip())
    elif isinstance(extends, str):
        out.add(extends.strip())
    return {name for name in out if name}


def _plane(spec):
    """The xiaomihub.plane label on `spec`, or None. Both label spellings."""
    labels = spec.get("labels")
    if isinstance(labels, dict):
        return labels.get(PLANE_LABEL)
    if isinstance(labels, list):
        for item in labels:
            name, sep, value = item.partition("=")
            if sep and name.strip() == PLANE_LABEL:
                return value.strip()
    return None


class ComposeLanProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = COMPOSE.read_text(encoding="utf-8")
        cls.services = _parse_services(cls.text)

    def test_no_lan_plane_service(self):
        self.assertNotIn("lan_plane", self.services)
        self.assertNotRegex(self.text, r"(?m)^  lan_plane:")

    def test_no_compose_profile_lan(self):
        for name, spec in self.services.items():
            self.assertFalse(
                spec["profiles"] and "lan" in spec["profiles"],
                "unexpected lan profile on %s" % name,
            )
        self.assertNotIn('profiles: ["lan"]', self.text)

    def test_service_set_is_exactly_six(self):
        self.assertEqual(
            sorted(self.services),
            [
                "cloud_ot",
                "miot_central",
                "ot_host",
                "sidecar",
                "xh_lan_nat",
                "xh_vendor",
            ],
        )

    def test_default_service_list(self):
        default = sorted(
            name
            for name, spec in self.services.items()
            if not spec["profiles"]
        )
        self.assertEqual(
            default,
            ["miot_central", "ot_host", "sidecar", "xh_lan_nat"],
        )
        self.assertNotIn("lan_plane", default)
        self.assertNotIn("cloud_ot", default)
        self.assertNotIn("central_link", default)
        self.assertNotIn("xh_vendor", default)
        self.assertNotIn("luci_shim", default)
        self.assertNotIn("xh_mdns_observer", default)
        self.assertNotIn("xh_mdnsd", default)
        self.assertNotIn("xh_miio_bt", default)

    def test_no_retired_service_names(self):
        for name in (
            "luci_shim",
            "xh_mdns_observer",
            "xh_mdnsd",
            "xh_miio_bt",
            "central_link",
        ):
            self.assertNotIn(name, self.services)
            self.assertNotRegex(self.text, r"(?m)^  %s:" % re.escape(name))

    def test_no_central_link_service(self):
        self.assertNotIn("central_link", self.services)

    def test_sidecar_carries_observer_env_without_observer_only_on_container(self):
        self.assertIn("sidecar", self.services)
        self.assertIsNone(self.services["sidecar"]["profiles"])
        block = _service_block(self.text, "sidecar")
        self.assertIn("network_mode: host", block)
        self.assertIn("container_name: xiaomihub_sidecar", block)
        self.assertIn("XH_PRODUCTION_SEEN_FILE: /work/data/local/production-central.seen", block)
        self.assertIn('MDNS_REFLECT_TO: "${MDNS_REFLECT_TO:-192.168.139.2}"', block)
        self.assertIn('MDNS_REFLECT_PORT: "${MDNS_REFLECT_PORT:-15353}"', block)
        self.assertIn('./hub.yaml:/work/hub.yaml:ro', block)
        self.assertIn('./data/local:/work/data/local', block)
        self.assertIn('./lan:/work/lan:ro', block)
        # Observer-only must not be a container env: lan/run.py would inherit it.
        self.assertNotIn("XH_MDNS_OBSERVER_ONLY", block)
        self.assertNotIn("privileged: true", block)
        self.assertNotIn("NET_ADMIN", block)
        self.assertNotRegex(block, r"(?m)^\s+ports:")
        self.assertNotIn("MDNS_INSTANCE", block)

    def test_ot_host_shares_miot_central_netns(self):
        self.assertIn("ot_host", self.services)
        self.assertIsNone(self.services["ot_host"]["profiles"])
        block = _service_block(self.text, "ot_host")
        self.assertTrue(block, "ot_host service missing from docker-compose.yml")
        self.assertIn("network_mode: service:miot_central", block)
        self.assertIn("container_name: xiaomihub_ot_host", block)
        self.assertIn("depends_on:", block)
        self.assertIn("miot_central", block)
        self.assertIn('entrypoint: ["python3", "-u", "/app/run.py"]', block)
        self.assertIn("./ot/run.py:/app/run.py:ro", block)
        self.assertIn("./ot/mock_ot.py:/app/mock_ot.py:ro", block)
        self.assertIn("./lan/central_link.py:/app/central_link.py:ro", block)
        self.assertIn("./ot/centralctl_peer.py:/app/centralctl_peer.py:ro", block)
        self.assertIn("./ot/helper_client.py:/app/helper_client.py:ro", block)
        self.assertIn("./ot/cloud_bind.py:/app/cloud_bind.py:ro", block)
        self.assertIn("./.tools/miio:/.tools/miio:ro", block)
        self.assertIn("MOCK_OT_HOST: \"127.0.0.1\"", block)
        # Blank, not "54322,54323": hub.yaml local.ot_ports owns these and
        # mock_ot._ports_spec() only reaches it when the variable is unset or
        # blank. test_compose_hub_keys loads mock_ot against exactly what this
        # line hands it, so a literal here is a second place the ports are
        # written and the two drift apart silently.
        self.assertIn('MOCK_OT_PORTS: "${MOCK_OT_PORTS:-}"', block)
        self.assertIn("IDENTITY_DIR: /work/identity/current", block)
        self.assertIn("EXTERNAL_DIR: /work/external", block)
        self.assertIn("XIAOMIHUB_LIB: /work/lib", block)
        self.assertIn("XIAOMIHUB_ROOT: /work", block)
        self.assertIn('XH_VENDOR_OT: "${XH_VENDOR_OT:-}"', block)
        self.assertIn('SIDECAR_LAN_IP: "192.168.1.206"', block)
        self.assertIn('SIDECAR_LAN_GW: "192.168.1.202"', block)
        self.assertNotIn("privileged: true", block)
        self.assertNotIn("NET_ADMIN", block)
        self.assertNotIn("network_mode: host", block)
        self.assertNotRegex(block, r"(?m)^\s+profiles:")
        self.assertNotRegex(block, r"(?m)^\s+ports:")
        self.assertNotIn("8086", block)
        self.assertNotIn("18883", block)
        self.assertNotIn("100000001", block)

    def test_xh_lan_nat_is_default_host_net_sidecar(self):
        self.assertIn("xh_lan_nat", self.services)
        self.assertIsNone(self.services["xh_lan_nat"]["profiles"])
        block = _service_block(self.text, "xh_lan_nat")
        self.assertTrue(block, "xh_lan_nat service missing from docker-compose.yml")
        self.assertIn("network_mode: host", block)
        self.assertIn("privileged: true", block)
        self.assertIn("NET_ADMIN", block)
        self.assertIn("public.ecr.aws/docker/library/alpine:3.20", block)
        self.assertIn("container_name: xh_lan_nat", block)
        self.assertIn("./scripts/lan-nat.sh:/lan-nat.sh:ro", block)
        self.assertIn("./data/local:/xh-local:ro", block)
        self.assertIn('XH_CENTRAL_HOST: "${XH_CENTRAL_HOST:-}"', block)
        self.assertIn("XH_PRODUCTION_SEEN_FILE: /xh-local/production-central.seen", block)
        self.assertNotIn("192.168.1.129", block)
        self.assertNotIn("XH_LAN_NAT_DST:", block)
        self.assertNotIn('XH_LAN_NAT_DST: "192.168.1.202"', block)
        self.assertNotIn("8086", block)
        self.assertNotIn("100000001", block)
        self.assertNotRegex(block, r"(?m)^\s+ports:")

    def test_xh_vendor_profile_merges_mdnsd_and_miio_bt(self):
        self.assertIn("xh_vendor", self.services)
        self.assertEqual(self.services["xh_vendor"]["profiles"], ["xh_vendor"])
        block = _service_block(self.text, "xh_vendor")
        self.assertTrue(block, "xh_vendor service missing from docker-compose.yml")
        self.assertIn("network_mode: service:miot_central", block)
        self.assertIn("pid: service:miot_central", block)
        self.assertIn("privileged: true", block)
        self.assertIn("container_name: xh_vendor", block)
        self.assertIn('profiles: ["xh_vendor"]', block)
        self.assertIn("depends_on:", block)
        self.assertIn("miot_central", block)
        self.assertIn("working_dir: /", block)
        self.assertIn("./scripts/xh-vendor-run.sh:/opt/xh-vendor-run.sh:ro", block)
        self.assertIn('XH_VENDOR_MDNSD: "${XH_VENDOR_MDNSD:-}"', block)
        self.assertIn('XH_VENDOR_MIIO_BT: "${XH_VENDOR_MIIO_BT:-}"', block)
        self.assertIn("./external:/tmp/miot_central", block)
        self.assertIn("./data:/data", block)
        self.assertIn("./data/local/mdnsd-bin:/musl:ro", block)
        self.assertIn("./data/local/miio_bt-bin/miio_bt:/opt/miio_bt:ro", block)
        self.assertIn("./scripts/miio_bt-run.sh:/opt/miio_bt-run.sh:ro", block)
        self.assertNotRegex(block, r"(?m)^\s+ports:")
        self.assertNotIn("100000001", block)
        self.assertNotIn("network_mode: host", block)

    def test_cloud_ot_has_cloud_ot_profile_only(self):
        self.assertIn("cloud_ot", self.services)
        self.assertEqual(self.services["cloud_ot"]["profiles"], ["cloud_ot"])

    def test_sidecar_is_the_supervisor(self):
        self.assertIn("./luci/run.py:/app/run.py:ro", self.text)
        self.assertIn("./lan:/work/lan:ro", self.text)
        self.assertIn("./luci/luci_shim.py:/app/luci_shim.py:ro", self.text)
        self.assertIn('entrypoint: ["python3", "-u", "/app/run.py"]', self.text)
        self.assertNotIn('entrypoint: ["python3", "-u", "/app/luci_shim.py"]', self.text)
        self.assertIn('LUCI_BIND: "${LUCI_BIND:-127.0.0.1}"', self.text)
        self.assertIn('LUCI_PORT: "${LUCI_PORT:-}"', self.text)
        self.assertNotIn("xiaomihub_lan", self.text)
        self.assertNotIn("xiaomihub_luci_shim", self.text)

    def test_sidecar_does_not_force_primary_mdns_profile(self):
        """MDNS_PROFILE_ROLE=primary published competing 主; 备 is the shape."""
        block = _service_block(self.text, "sidecar")
        self.assertNotRegex(
            block, r"(?m)^\s+MDNS_PROFILE_ROLE:\s*primary\s*(?:#.*)?$"
        )
        self.assertNotIn("MDNS_PROFILE_ROLE: primary", block)

    def test_miot_central_stays_the_vendor_image(self):
        block = _service_block(self.text, "miot_central")
        self.assertIn("image: miot_central:local", block)
        self.assertIn("platform: linux/arm/v7", block)
        self.assertIn("privileged: true", block)
        self.assertIn("network_mode: host", block)
        self.assertIn('command: ["busybox", "init"]', block)

    def test_matches_pyyaml_when_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        doc = yaml.safe_load(self.text)
        services = doc["services"]
        self.assertNotIn("lan_plane", services)
        default = sorted(
            name for name, spec in services.items() if not spec.get("profiles")
        )
        self.assertNotIn("lan_plane", default)
        self.assertEqual(
            default,
            ["miot_central", "ot_host", "sidecar", "xh_lan_nat"],
        )
        self.assertEqual(
            sorted(services),
            [
                "cloud_ot",
                "miot_central",
                "ot_host",
                "sidecar",
                "xh_lan_nat",
                "xh_vendor",
            ],
        )
        ot = services["ot_host"]
        self.assertIsNone(ot.get("profiles"))
        self.assertEqual(ot.get("network_mode"), "service:miot_central")
        self.assertEqual(ot.get("container_name"), "xiaomihub_ot_host")
        self.assertNotIn("privileged", ot)
        self.assertEqual(ot["entrypoint"], ["python3", "-u", "/app/run.py"])
        self.assertEqual(ot["environment"]["XH_VENDOR_OT"], "${XH_VENDOR_OT:-}")
        self.assertEqual(ot["environment"]["SIDECAR_LAN_GW"], "192.168.1.202")
        self.assertEqual(
            {name for name, s in self.services.items() if s["profiles"]},
            {name for name, s in services.items() if s.get("profiles")},
        )
        sidecar = services["sidecar"]
        self.assertIsNone(sidecar.get("profiles"))
        self.assertEqual(sidecar["entrypoint"], ["python3", "-u", "/app/run.py"])
        self.assertIn("./lan:/work/lan:ro", sidecar["volumes"])
        self.assertEqual(sidecar["environment"]["LUCI_BIND"], "${LUCI_BIND:-127.0.0.1}")
        self.assertEqual(sidecar["environment"]["LUCI_PORT"], "${LUCI_PORT:-}")
        self.assertNotEqual(sidecar["environment"].get("MDNS_PROFILE_ROLE"), "primary")
        self.assertNotIn("MDNS_PROFILE_ROLE", sidecar["environment"])
        self.assertNotIn("XH_MDNS_OBSERVER_ONLY", sidecar["environment"])
        vendor = services["xh_vendor"]
        self.assertEqual(vendor.get("profiles"), ["xh_vendor"])
        self.assertEqual(vendor.get("working_dir"), "/")
        self.assertEqual(vendor.get("pid"), "service:miot_central")
        self.assertEqual(vendor.get("network_mode"), "service:miot_central")


class ComposeProfileReferenceTests(unittest.TestCase):
    """A `profiles:` key is not on its own enough to keep a profiled unit down.

    The cases above check that xh_vendor and cloud_ot each carry a profile and
    are absent from the set of services with no profile. Both stay true when a
    default service gains `depends_on: [xh_vendor]` — and Compose resolves
    references across profiles:

      * scripts/up.sh runs `docker compose up -d --remove-orphans miot_central
        sidecar ot_host xh_lan_nat`, naming the services explicitly. For an
        explicitly targeted service Compose starts "any of its declared
        dependencies via depends_on" whatever profile they carry, so one
        `depends_on` line in a default service is `xh up` starting xh_vendor —
        with no `--profile xh_vendor` anywhere, which is the one thing
        scripts/up.sh, scripts/test-init.sh and this file's own docstring all
        promise.
      * for the untargeted spelling the compose spec says the model is instead
        *invalid*, and Compose errors out. That is not a vendor plane inside
        miot_central's namespaces, but it is a default `docker compose up` that
        does not come up.

    Either way the answer is the same: nothing in the default set may reference
    anything profiled. The spec names `depends_on` alongside `links`,
    `volumes_from`, `extends` and the `service:xxx` shared-resource syntax as
    the forms that carry this, so _references() reads all of them rather than
    the one this file happens to use today — ot_host already reaches
    miot_central by `network_mode: service:miot_central`, so the shape is
    present and the two are only both default by luck of the draw.

    The label is checked here for the opposite reason it used to be: it named
    the LAN plane while that was a unit of its own, and nothing reads it now
    that scripts/lan.sh selects sidecar by container_name. So the assertion is
    that no service still carries `xiaomihub.plane: lan` — a stale label is a
    second name for a thing that no longer exists, and
    `docker ps --filter label=xiaomihub.plane=lan` printing a row is how an
    operator would find out the two disagree.
    """

    @classmethod
    def setUpClass(cls):
        cls.text = COMPOSE.read_text(encoding="utf-8")
        cls.refs = _parse_refs(cls.text)

    def _profiled(self):
        return {
            name for name, spec in self.refs.items() if spec.get("profiles")
        }

    def test_no_default_service_references_a_profiled_service(self):
        profiled = self._profiled()
        # Vacuous with nothing profiled, and vacuous with nothing referring.
        self.assertTrue(profiled, "no profiled service; the reader is not working")
        seen = 0
        for name, spec in self.refs.items():
            if spec.get("profiles"):
                continue
            for target in _references(spec):
                seen += 1
                with self.subTest(service=name, references=target):
                    self.assertNotIn(
                        target, profiled,
                        f"{name} starts by default and references {target}, "
                        f"which is behind profile "
                        f"{self.refs[target].get('profiles')}. Compose resolves "
                        f"that reference across the profile, so `xh up` would "
                        f"start {target} with no --profile.",
                    )
        self.assertGreaterEqual(
            seen, 1, "no cross-service references found; the reader is not working"
        )

    def test_no_service_is_still_labelled_or_profiled_with_the_retired_lan(self):
        """Both halves of the retired unit, gone together.

        The label and the profile named the same service while the LAN plane
        was one, and a tree that has only dropped one of them is worse than one
        that has dropped neither: labelled but unprofiled is a unit `xh up`
        starts and nothing can stop by profile; profiled but unlabelled is one
        an operator filtering on the label cannot see.
        """
        by_label = {
            name for name, spec in self.refs.items()
            if _plane(spec) == RETIRED_PLANE
        }
        by_profile = {
            name for name, spec in self.refs.items()
            if RETIRED_PROFILE in (spec.get("profiles") or [])
        }
        self.assertEqual(
            by_label, set(),
            f"{sorted(by_label)} still carry {PLANE_LABEL}={RETIRED_PLANE}, "
            f"which named the LAN plane while it was a unit of its own")
        self.assertEqual(
            by_profile, set(),
            f"{sorted(by_profile)} are still behind compose profile "
            f"{RETIRED_PROFILE!r}, which selects nothing")

    def test_every_service_says_which_plane_it_is_on(self):
        # An operator selects with this label (`docker ps --filter
        # label=xiaomihub.plane=local`), so a service without one is invisible
        # to that whichever plane it actually belongs to. xh_vendor was the one
        # missing, for exactly as long as nothing read the label.
        for name, spec in self.refs.items():
            with self.subTest(service=name):
                self.assertIn(
                    _plane(spec), PLANES,
                    f"{name} carries no usable {PLANE_LABEL} label",
                )

    def test_the_reader_agrees_with_pyyaml_on_the_keys_it_reads(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        doc = yaml.safe_load(self.text)["services"]
        self.assertEqual(set(self.refs), set(doc))
        for name, spec in doc.items():
            for key in _REF_KEYS:
                with self.subTest(service=name, key=key):
                    want = spec.get(key)
                    if isinstance(want, dict):
                        want = {k: str(v) for k, v in want.items()}
                    elif isinstance(want, list):
                        want = [str(v) for v in want]
                    elif want is not None:
                        want = str(want)
                    self.assertEqual(want, self.refs[name].get(key))

    def test_the_reader_sees_the_reference_forms_it_claims_to(self):
        # The reader is the whole test, so it gets its own fixture: every
        # spelling of a reference, and both spellings of profiles and labels.
        text = """\
services:
  plain:
    image: a
    labels:
      xiaomihub.plane: local
  gated:
    image: b
    profiles: ["lan"]
    labels:
      - "xiaomihub.plane=lan"
  gated_block:
    image: c
    profiles:
      - lan
  by_depends_list:
    image: d
    depends_on:
      - gated
  by_depends_map:
    image: e
    depends_on:
      gated:
        condition: service_started
  by_netns:
    image: f
    network_mode: service:gated
  by_links:
    image: g
    links:
      - "gated:cap"
  by_volumes:
    image: h
    volumes_from:
      - gated
  by_extends:
    image: i
    extends:
      service: gated
  clean_ref:
    image: j
    depends_on:
      - plain
"""
        refs = _parse_refs(text)
        self.assertEqual(refs["gated"]["profiles"], ["lan"])
        self.assertEqual(refs["gated_block"]["profiles"], ["lan"])
        self.assertEqual(_plane(refs["plain"]), "local")
        self.assertEqual(_plane(refs["gated"]), "lan")
        for name in (
            "by_depends_list", "by_depends_map", "by_netns", "by_links",
            "by_volumes", "by_extends",
        ):
            with self.subTest(service=name, expect="flagged"):
                self.assertIn("gated", _references(refs[name]))
        with self.subTest(service="clean_ref", expect="clean"):
            self.assertEqual(_references(refs["clean_ref"]), {"plain"})
        with self.subTest(service="plain", expect="no references"):
            self.assertEqual(_references(refs["plain"]), set())


def _shell_scripts():
    """[(path, text)] for every shell script git tracks, minus the suites.

    By content and not by suffix: scripts/xh and scripts/gw_runlevel.local are
    shell and neither ends in .sh. The two shell runners are excluded because
    they assert *on* these strings -- scripts/test-init.sh says
    `assert_not_contains "up never composes --profile lan"`, which is the
    behaviour this scan states statically and would otherwise trip it.
    """
    out = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"],
        capture_output=True, text=True, timeout=60, check=True,
    ).stdout
    found = []
    for rel in (p for p in out.split("\0") if p):
        name = Path(rel).name
        if name.startswith("test_") or name.startswith("test-"):
            continue
        path = ROOT / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:  # pragma: no cover - tracked and readable
            continue
        first = text.split("\n", 1)[0]
        if rel.endswith(".sh") or re.match(r"^#!.*\b(?:ba|da|k|z)?sh\b", first):
            found.append((rel, text))
    return found


class ComposeStartCommandTests(unittest.TestCase):
    """What the compose file says, and what the scripts ask compose to do.

    Everything above is about docker-compose.yml, and none of it can see the
    other half: a `profiles:` key does not stop `docker compose --profile
    xh_vendor up -d xh_vendor` from being written into a script, and that one
    line is a privileged unit inside miot_central's namespaces in the default
    start with the compose file completely unchanged. The behavioural suites do
    check the LAN half of this -- scripts/test-init.sh and scripts/test-shell.sh
    assert that nothing emits `--profile lan`, eight times between them -- but
    only for the scripts they drive, so a new script, or a new branch of an old
    one they do not reach, is the invariant back to being a comment.

    Four rules, each the shape of a way to start something that must stay down:

      * `--profile <p>` with a starting verb belongs to the one script that owns
        `<p>` and nowhere else. Not to `--profile cloud_ot stop` and
        `--profile cloud_ot rm -f`, which scripts/miio_cloud_ot.sh needs on its
        way back out and which start nothing.
      * naming a profiled service on a starting verb, same rule. `--profile` and
        the service name are two halves of the same command and either one in
        the wrong script is the same outcome.
      * `--profile lan` and `lan_plane` belong to no script at all, on any verb.
        The LAN plane is lan/run.py's children inside sidecar, armed by a flag
        file and a hub.yaml gate, so there is nothing for that profile to select
        and a script still passing it is one that has not caught up -- while
        still printing "started", which is what makes it worth a rule of its
        own rather than a comment.
      * every `docker compose ... up` names the services it starts. This is
        what makes the whole arrangement hold against COMPOSE_PROFILES, which
        is the spelling of `--profile` that needs no flag anywhere in the tree:
        with the operator's environment saying `COMPOSE_PROFILES=xh_vendor`, a
        bare `docker compose up -d` starts xh_vendor and an
        `up -d miot_central sidecar ot_host xh_lan_nat` does not. Every up in
        the tree names its services today, so the property is checkable rather
        than aspirational -- and nothing sets COMPOSE_PROFILES either, which is
        the fifth rule below.
    """

    # Verbs that bring a container up. `create` makes one without starting it,
    # which is still a container compose then starts on the next `up`.
    STARTING = ("up", "start", "run", "create")
    # profile -> the one script allowed to start it. xh_vendor has no entry: its
    # owner is ot/ota_apply.py, which composes an argv rather than a shell line,
    # so no script this scan can see may name it at all.
    PROFILE_OWNERS = {"cloud_ot": "scripts/miio_cloud_ot.sh"}

    @classmethod
    def setUpClass(cls):
        cls.text = COMPOSE.read_text(encoding="utf-8")
        parsed = _parse_services(cls.text)
        cls.services = sorted(parsed)
        # {service: profiles} for the units a plain `up` must not reach.
        cls.profiled = {
            name: spec["profiles"] for name, spec in parsed.items()
            if spec["profiles"]
        }
        cls.commands = cls._compose_commands()

    @staticmethod
    def _compose_commands():
        """[(path, lineno, text)] for every docker compose command in a script.

        Continuation lines are joined first: scripts/up.sh writes its `up`
        across two physical lines and scripts/miio_cloud_ot.sh writes all three
        of its invocations across two, so `--profile cloud_ot` and the verb it
        belongs to are never on the same one.
        """
        found = []
        for rel, text in _shell_scripts():
            lines = text.split("\n")
            idx = 0
            while idx < len(lines):
                start = idx
                joined = lines[idx]
                while joined.rstrip().endswith("\\") and idx + 1 < len(lines):
                    idx += 1
                    joined = joined.rstrip()[:-1] + " " + lines[idx]
                idx += 1
                stripped = joined.strip()
                if stripped.startswith("#") or "docker compose" not in stripped:
                    continue
                found.append((rel, start + 1, stripped))
        return found

    # Shell punctuation that ends a word without being part of it. Stripped
    # because these commands are written inside `if ! ... ; then` and pipelines,
    # so the service name arrives as `luci_shim;` and matched nothing -- which
    # would have read as "this up names no service" for three scripts that name
    # one.
    _EDGE = ";&|()<>\"'`"

    def _words(self, command: str) -> list:
        """`command` split on whitespace, from `docker compose` onwards."""
        tail = command.split("docker compose", 1)[1]
        return [word.strip(self._EDGE) for word in tail.split()]

    def _verb(self, command: str):
        """The compose subcommand, or None for a line that carries no verb.

        The first bare word after the global flags that is a known subcommand.
        A line that is an `echo` about a failed compose call has none, which is
        how those are left out without naming them.
        """
        known = set(self.STARTING) | {
            "stop", "rm", "down", "ps", "logs", "config", "kill", "restart",
            "exec", "pull", "build", "images", "port", "top", "events", "cp",
        }
        for word in self._words(command):
            if word in known:
                return word
        return None

    def _profile_of(self, words):
        """The profile a `--profile <p>` / `--profile=<p>` flag names, or None."""
        for idx, word in enumerate(words):
            if word == "--profile":
                return words[idx + 1] if idx + 1 < len(words) else None
            if word.startswith("--profile="):
                return word.split("=", 1)[1] or None
        return None

    def test_only_the_owner_starts_a_profiled_service(self):
        seen = 0
        for rel, lineno, command in self.commands:
            if "--profile" not in command:
                continue
            words = self._words(command)
            profile = self._profile_of(words)
            if profile not in self.PROFILE_OWNERS:
                continue
            verb = self._verb(command)
            if verb not in self.STARTING:
                continue
            seen += 1
            owner = self.PROFILE_OWNERS[profile]
            with self.subTest(path=rel, line=lineno):
                self.assertEqual(
                    rel, owner,
                    f"{rel}:{lineno} composes `--profile {profile} {verb}`, "
                    f"which starts a unit the default `up` must not reach. That "
                    f"belongs to {owner}, which checks its own gate first: "
                    f"{command}")
        # Non-vacuous, and in the direction that matters: if nothing starts the
        # profile the scan passes on a tree where the owner is broken.
        self.assertEqual(
            seen, len(self.PROFILE_OWNERS),
            f"expected one starting command per owned profile "
            f"({sorted(self.PROFILE_OWNERS)}); a profile no script starts is "
            f"this case reading nothing")

    def test_only_the_owner_names_a_profiled_service_on_a_starting_verb(self):
        for rel, lineno, command in self.commands:
            if self._verb(command) not in self.STARTING:
                continue
            words = self._words(command)
            for name in sorted(self.profiled):
                if name not in words:
                    continue
                owner = self.PROFILE_OWNERS.get(name)
                with self.subTest(path=rel, line=lineno, service=name):
                    self.assertEqual(
                        rel, owner,
                        f"{rel}:{lineno} starts {name} by name, and it is behind "
                        f"compose profile {self.profiled[name]}, which "
                        + (f"belongs to {owner}" if owner
                           else "no shell script may start")
                        + f": {command}")
        self.assertTrue(
            self.profiled,
            "no profiled service in the compose file, so the case above passed "
            "without reading anything")

    def test_no_compose_command_still_arms_the_retired_lan_profile(self):
        """Both spellings of the retired unit, on any verb, in any script.

        Neither selects anything: the service is gone from the compose file, so
        `--profile lan` is a flag with nothing behind it and `lan_plane` is a
        name compose does not know. What makes that worth a rule rather than a
        comment is that it fails *quietly* -- `xh lan start` is the command an
        operator runs to arm the LAN plane, and a script still composing the
        retired spelling prints "armed" with nothing bound.
        """
        offenders = [
            (rel, lineno, command) for rel, lineno, command in self.commands
            if ({RETIRED_PROFILE, RETIRED_SERVICE}
                & set(self._words(command)))
        ]
        self.assertEqual(
            offenders, [],
            "still composes the retired LAN unit: "
            + "; ".join(f"{rel}:{lineno}: {command}"
                        for rel, lineno, command in offenders))

    def test_every_up_names_the_services_it_starts(self):
        """A bare `up` is whatever the active profiles happen to select.

        Which is the door COMPOSE_PROFILES comes through: it needs no flag in
        any file here, so `COMPOSE_PROFILES=xh_vendor docker compose up -d` in
        an operator's shell is a privileged unit inside miot_central's
        namespaces, and the same variable in front of
        `up -d miot_central sidecar ot_host xh_lan_nat` is not.
        """
        seen = 0
        for rel, lineno, command in self.commands:
            if self._verb(command) != "up":
                continue
            seen += 1
            named = [w for w in self._words(command) if w in self.services]
            with self.subTest(path=rel, line=lineno):
                self.assertNotEqual(
                    named, [],
                    f"{rel}:{lineno} composes `up` without naming a service, "
                    f"so it starts whatever the active profiles select: "
                    f"{command}")
        # scripts/up.sh, scripts/lan.sh (twice), scripts/luci-shim.sh,
        # scripts/identity-panel.sh, scripts/activate-identity.sh (twice, one of
        # them the RECREATE_CMD string it then runs) and
        # scripts/miio_cloud_ot.sh -- the profiled one, and the reason this is a
        # floor rather than a count.
        self.assertGreaterEqual(seen, 7,
                                "no `up` commands found; the reader is broken")

    def test_nothing_in_the_tree_sets_compose_profiles(self):
        """The spelling that enables a profile with no --profile anywhere.

        Scanned over every tracked file rather than the shell scripts, because
        an env var reaches compose from a Dockerfile, a compose `environment:`
        block or a .env just as well as from a script.
        """
        out = subprocess.run(
            ["git", "-C", str(ROOT), "grep", "-l", "COMPOSE_PROFILES"],
            capture_output=True, text=True, timeout=60,
        )
        offenders = [
            rel for rel in out.stdout.split("\n")
            if rel and not Path(rel).name.startswith(("test_", "test-"))
        ]
        self.assertEqual(offenders, [], "sets COMPOSE_PROFILES")

    def test_the_reader_sees_the_shapes_it_claims_to(self):
        cases = (
            ("docker compose --profile cloud_ot up -d --pull never cloud_ot",
             "up", "cloud_ot"),
            ("docker compose --profile cloud_ot stop cloud_ot", "stop",
             "cloud_ot"),
            ("docker compose --profile cloud_ot rm -f cloud_ot", "rm",
             "cloud_ot"),
            ("docker compose --profile=xh_vendor up -d xh_vendor", "up",
             "xh_vendor"),
            ("docker compose up -d --force-recreate sidecar", "up", None),
            ("docker compose -f x.yml ps -a --filter label=y", "ps", None),
            # A `--profile` with nothing after it names nothing, rather than
            # reading the verb as the profile.
            ("docker compose up -d --profile", "up", None),
            # An echo about a failed call is not a call.
            ('echo "docker compose failed (daemon not running?)" >&2',
             None, None),
        )
        for command, verb, profile in cases:
            with self.subTest(command=command):
                self.assertEqual(self._verb(command), verb)
                self.assertEqual(self._profile_of(self._words(command)),
                                 profile)

    def test_the_reader_joins_a_continued_command(self):
        # scripts/up.sh writes its `up` across two physical lines and
        # scripts/miio_cloud_ot.sh writes all three of its invocations across
        # two, so in each the verb and the service it belongs to are never on
        # the same one. Unjoined they read as a verb naming nothing and a
        # service under no verb, which the two cases above would both report as
        # "the reader is broken" while the tree was in fact correct.
        up = [command for rel, _line, command in self.commands
              if rel == "scripts/up.sh"]
        self.assertEqual(len(up), 1, f"up.sh compose commands: {up}")
        self.assertEqual(self._verb(up[0]), "up")
        self.assertEqual(
            [w for w in self._words(up[0]) if w in self.services],
            ["miot_central", "sidecar", "ot_host", "xh_lan_nat"],
            "the default start, read off the two joined lines")
        cloud = [command for rel, _line, command in self.commands
                 if rel == "scripts/miio_cloud_ot.sh"]
        self.assertEqual(len(cloud), 3, f"miio_cloud_ot.sh commands: {cloud}")
        self.assertEqual([self._verb(c) for c in cloud], ["up", "stop", "rm"])
        self.assertEqual(
            [self._profile_of(self._words(c)) for c in cloud],
            ["cloud_ot"] * 3)


if __name__ == "__main__":
    unittest.main()
