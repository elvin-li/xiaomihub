"""Offline guard: docker-compose.yml must not pin a value hub.yaml owns.

hub.yaml opens by calling itself the single source of truth, and four of the
five entrypoints that read it resolve a key only when the matching environment
variable is unset or blank. So an environment value written as a literal in
docker-compose.yml does not duplicate the key it copies -- it replaces it, and
only for the processes compose starts, which is every process in the actual
deployment.

What that cost, before this file existed:

  * `LUCI_PORT: "18088"`. luci_shim binds LUCI_PORT when it is set, so
    `local.luci_port: 18099` moved scripts/status.sh, scripts/luci-shim.sh,
    scripts/identity-panel.sh, lib/miio_discover.py _luci_ports() and xh_port
    in scripts/lib.sh -- every reader that tells an operator where the shim is,
    and the one that probes it -- onto a port nothing held, while /identity
    stayed on 18088. luci_shim._port() and _hub_yaml_port() are both written
    around the sentence "the listener has to be where they say it is"; the
    compose file was the one place still saying otherwise.
  * `MOCK_OT_PORTS: "54322,54323"`. mock_ot._ports_spec() reaches
    local.ot_ports only for a blank value, and luci_shim reports that key to
    the App on miio_ot and misystem/status -- so editing it changed what the
    shim advertised without changing what the sidecar bound.
  * `MIIO_ADVERTISE_IP` / `MDNS_IP`. miio_info.advertise_ip() reads both before
    local.host, and the compose comment directly above them said "from hub.yaml
    local.host" while the value was a copy of it.

The check is textual and starts no process: this module reads
docker-compose.yml, interpolates it the way compose would with no shell
environment and no .env file, and then loads the two entrypoints against a
temporary hub.yaml to confirm each one lands on the key rather than on a
literal. `${NAME:-}` rather than a deleted key, so the override an operator can
still set for one run stays discoverable in the file that documents it.

All five are on two services now. When this file was written the LAN plane was
its own `lan_plane` unit and luci was `luci_shim`; both are `sidecar` since
compose grew a supervisor, and the LAN workers are lan/run.py's children inside
it -- so the container environment is what miio_lan and mdns_advertise inherit,
and a literal there replaces a hub.yaml key for every one of them at once.
"""
import importlib.util
import os
import re
import tempfile
import unittest
from pathlib import Path

import hubconf
import miio_info

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"

# (service, environment variable, the hub.yaml key it must defer to or None for
# a value whose default lives in the code). None is not an exemption: it still
# has to interpolate to nothing, because a literal here is a second place the
# same fact is written and the two drift apart silently.
HUB_OWNED = (
    ("sidecar", "LUCI_PORT", "local.luci_port"),
    ("ot_host", "MOCK_OT_PORTS", "local.ot_ports"),
    ("sidecar", "MIIO_ADVERTISE_IP", "local.host"),
    ("sidecar", "MDNS_IP", "local.host"),
    ("sidecar", "MIIO_FW_VER", None),  # miio_info.DEFAULT_FW_VER
)

# ${NAME}, ${NAME:-default}, ${NAME-default} and the bare $NAME. Compose also
# has ${NAME:?err}, which is not a form anything here should be using: it fails
# the whole `up` rather than falling back.
_INTERP_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _strip_comment(value: str) -> str:
    if '"' in value or "'" in value:
        return value
    return value.split(" #", 1)[0].rstrip()


def _service_environments(text: str) -> dict:
    """{service: {VAR: raw value}} for every `environment:` block.

    The same indentation subset lib/test_compose_lan_profile.py reads, over the
    one key it does not: both the `VAR: value` mapping form this file uses and
    the `- VAR=value` sequence form, because a rewrite into the other spelling
    must not make this check pass by not looking.
    """
    services: dict[str, dict[str, str]] = {}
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
        if current is None or indent != 4 or stripped != "environment:":
            continue
        for follow in lines[idx + 1:]:
            fstripped = follow.strip()
            if not fstripped or fstripped.startswith("#"):
                continue
            if len(follow) - len(follow.lstrip(" ")) <= indent:
                break
            if fstripped.startswith("- "):
                name, sep, value = fstripped[2:].partition("=")
                if not sep:
                    continue
                services[current][_unquote(name)] = _unquote(_strip_comment(value))
                continue
            name, sep, value = fstripped.partition(":")
            if not sep:
                break
            services[current][name.strip()] = _unquote(_strip_comment(value))
    return services


def _interpolate(value: str, env: dict | None = None) -> str:
    """`value` as compose would expand it. Default env is empty on purpose.

    Compose interpolates from the shell and from .env, and neither is part of
    this checkout -- so "what does a clean `docker compose up` put in the
    container" is this function with nothing set.
    """
    env = {} if env is None else env

    def one(match: re.Match) -> str:
        braced, default, bare = match.group(1), match.group(2), match.group(3)
        if bare is not None:
            return env.get(bare, "")
        got = env.get(braced, "")
        if got:
            return got
        # `:-` and `-` differ only for a set-but-empty variable, which is the
        # `got` above; both fall back for an unset one.
        return default or ""

    return _INTERP_RE.sub(one, value)


class ComposeDefersToHubYamlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = COMPOSE.read_text(encoding="utf-8")
        cls.envs = _service_environments(cls.text)

    def _raw(self, service: str, name: str) -> str:
        self.assertIn(service, self.envs, f"no {service} service in the compose file")
        self.assertIn(
            name, self.envs[service],
            f"{service} no longer sets {name}; the override an operator can set "
            "for one run should stay written down, blank, rather than be deleted",
        )
        return self.envs[service][name]

    def test_a_clean_up_passes_nothing_for_a_key_hub_yaml_owns(self):
        for service, name, key in HUB_OWNED:
            with self.subTest(service=service, env=name):
                got = _interpolate(self._raw(service, name))
                self.assertEqual(
                    got.strip(), "",
                    f"{service} pins {name}={got!r}, which the process reads "
                    f"before {key or 'its own default'}; hub.yaml then names a "
                    "value nothing binds",
                )

    def test_the_operator_override_is_still_spelled_out(self):
        for service, name, _key in HUB_OWNED:
            with self.subTest(service=service, env=name):
                self.assertEqual(
                    self._raw(service, name), "${%s:-}" % name,
                    "the value should be an empty default for this variable, so "
                    "`NAME=... docker compose up` still works and the file still "
                    "says which variable does it",
                )

    def test_hub_yaml_names_every_key_these_defer_to(self):
        for _service, name, key in HUB_OWNED:
            if key is None:
                continue
            with self.subTest(env=name, key=key):
                self.assertTrue(
                    hubconf.get(key, "").strip(),
                    f"{name} defers to {key}, which hub.yaml does not name",
                )

    def test_matches_pyyaml_when_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        services = yaml.safe_load(self.text)["services"]
        for service, name, _key in HUB_OWNED:
            with self.subTest(service=service, env=name):
                env = services[service]["environment"]
                if isinstance(env, list):
                    env = dict(item.partition("=")[::2] for item in env)
                self.assertEqual(str(env[name]), self.envs[service][name])


class _HubYamlSandbox(unittest.TestCase):
    """A hub.yaml that says something other than the checked-in one.

    Both values below differ from the real file, which is the whole point: a
    test written against 18088 and 54322,54323 would have passed just as well
    with the literals compose used to pin, because the literals were copies of
    those keys. The keys have to be able to *move* the listener.
    """

    LUCI_PORT = 18099
    OT_PORTS = "54422,54423"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        hub = Path(self.tmp.name) / "hub.yaml"
        hub.write_text(
            "local:\n"
            f"  luci_port: {self.LUCI_PORT}\n"
            f'  ot_ports: "{self.OT_PORTS}"\n'
            "  host: 10.9.8.7\n"
            "lan_plane:\n"
            "  enabled: false\n",
            encoding="utf-8",
        )
        self._orig_hub = hubconf.HUB
        hubconf.HUB = hub
        hubconf.invalidate_cache()
        self.addCleanup(hubconf.invalidate_cache)
        self.addCleanup(setattr, hubconf, "HUB", self._orig_hub)
        self.envs = _service_environments(COMPOSE.read_text(encoding="utf-8"))

    def compose_env(self, service: str, *names: str) -> dict:
        """The environment a clean `docker compose up` gives `service`."""
        block = self.envs.get(service, {})
        return {name: _interpolate(block.get(name, "")) for name in names}

    def with_env(self, values: dict) -> None:
        saved = {name: os.environ.get(name) for name in values}

        def restore():
            for name, was in saved.items():
                if was is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = was

        self.addCleanup(restore)
        os.environ.update(values)


class ComposeLetsHubYamlMoveTheListenersTests(_HubYamlSandbox):
    """The entrypoints, loaded with exactly what compose hands them."""

    def test_the_shim_binds_the_port_hub_yaml_names(self):
        identity = Path(self.tmp.name) / "identity"
        identity.mkdir()
        self.with_env(
            {
                "IDENTITY_DIR": str(identity),
                "XIAOMIHUB_ROOT": str(ROOT),
                **self.compose_env("sidecar", "LUCI_PORT", "LUCI_BIND"),
            }
        )
        spec = importlib.util.spec_from_file_location(
            "luci_shim_compose_env", ROOT / "luci" / "luci_shim.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.PORT, self.LUCI_PORT)
        # And still on loopback: this test moves a port, not the bind address.
        self.assertEqual(mod.BIND, "127.0.0.1")

    def test_ot_host_binds_the_ports_hub_yaml_names(self):
        identity = Path(self.tmp.name) / "ot-identity"
        external = Path(self.tmp.name) / "external"
        self.with_env(
            {
                "IDENTITY_DIR": str(identity),
                "EXTERNAL_DIR": str(external),
                "XIAOMIHUB_LIB": str(ROOT / "lib"),
                **self.compose_env("ot_host", "MOCK_OT_PORTS", "MOCK_OT_HOST"),
            }
        )
        spec = importlib.util.spec_from_file_location(
            "mock_ot_compose_env", ROOT / "ot" / "mock_ot.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.PORTS, [54422, 54423])
        # Loopback is MOCK_OT_HOST's, which compose does pin and hub.yaml does
        # not name; nothing here should have moved it.
        self.assertEqual(mod.LISTEN_HOST, "127.0.0.1")

    def test_the_lan_workers_advertise_the_address_hub_yaml_names(self):
        self.with_env(
            self.compose_env("sidecar", "MIIO_ADVERTISE_IP", "MDNS_IP",
                             "MIIO_FW_VER")
        )
        self.assertEqual(miio_info.advertise_ip(), "10.9.8.7")
        self.assertEqual(miio_info.firmware_ver(), miio_info.DEFAULT_FW_VER)


if __name__ == "__main__":
    unittest.main()
