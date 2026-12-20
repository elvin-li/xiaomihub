"""Contract test for the operator page IDENTITY_HTML in luci/luci_shim.py.

The page is restyled from time to time; what it does must not change. The
sets below were extracted once from the page as shipped in eeb06c1 and are
frozen here as literals, because CI has no access to old commits. A restyle
may move markup around freely, but this module fails when it drops an id, a
form control, a form method or action, a URL the script calls, a response
field the script reads, or when it pulls anything from outside the box.

The page is read from the source with ast, not by importing luci_shim, so
the module has no side effects and touches no identity store, no socket and
no file.
"""
import ast
import hashlib
import html.parser
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "luci" / "luci_shim.py"
VIEWS = ROOT / "luci" / "views.py"

PAGE_LIMIT = 80_000

OLD_IDS = frozenset({
    "auth-box", "auth-btn", "auth-form", "auth-heading", "auth-msg", "auth-pwd",
    "ble-enabled", "ble-form", "ble-heading", "ble-ka", "ble-ka-hint", "ble-msg",
    "ble-off", "ble-off-hint", "ble-reload", "ble-rssi", "ble-rssi-hint",
    "ble-save", "ble-status", "f", "flags", "ha-disc", "ha-enabled", "ha-form",
    "ha-heading", "ha-host", "ha-host-hint", "ha-msg", "ha-pass", "ha-pass-hint",
    "ha-port", "ha-port-hint", "ha-reload", "ha-save", "ha-status", "ha-tls",
    "ha-topic", "ha-user", "id-save", "identity-heading", "mesh-enabled",
    "mesh-filter", "mesh-filter-hint", "mesh-flags", "mesh-prov-enabled",
    "mesh-reconn", "mesh-reconn-hint", "mesh-reset", "mesh-rssi",
    "mesh-rssi-hint", "mesh-status", "msg", "reload", "show-auth",
})

# The identity form's inputs had no id (the script reads them by name), so a
# <label for> needs one; the sec-* ids are the targets of the page's section
# links. These are the only ids a restyle may add.
ALLOWED_NEW_IDS = frozenset({
    "id-did", "id-model", "id-vendor", "id-mac", "id-source-host",
    "id-miot-key", "id-token", "id-luci-pwd", "id-bound",
    "sec-identity", "sec-mesh", "sec-ble", "sec-mesh2", "sec-link", "sec-ha",
    "id-miot-key-hint", "id-token-hint", "id-luci-pwd-hint",
    "link-clear-key", "link-enabled", "link-form", "link-heading", "link-host",
    "link-host-hint", "link-key", "link-key-hint", "link-msg", "link-port",
    "link-port-hint", "link-reload", "link-save", "link-sock", "link-sock-hint",
    "link-status", "link-unix-auth",
    "off-appkey", "off-clear", "off-form", "off-geek-auto", "off-heading",
    "off-iv", "off-json", "off-mode", "off-msg", "off-netkey", "off-ota-btn",
    "off-passcode-btn", "off-promote", "off-qr-box", "off-qr-btn",
    "off-qr-canvas", "off-region", "off-reload", "off-save", "off-status",
    "off-uni", "sec-offline",
    "ble-gw-mode", "ble-gw-mode-hint", "ble-local-en", "esp-enabled",
    "esp-proxies", "esp-proxies-hint",
    "hdr-role", "hdr-auth", "logout-btn", "geek-btn",
    "health-strip", "health-heading", "diag-copy",
    "tile-role", "tile-role-sub", "tile-id", "tile-id-sub",
    "tile-ble", "tile-ble-sub", "tile-ha", "tile-ha-sub",
    "guide-box", "ble-adv", "mesh-adv", "toast",
    "pw-auth", "pw-key", "pw-tok", "pw-luci",
    "pw-link", "pw-ha", "pw-net", "pw-app",
})

FORMS = {
    "auth-form": ("POST", None),
    "f": ("POST", "/api/save"),
    "ble-form": ("POST", "/api/ble-gateway"),
    "link-form": ("POST", "/api/unihome-link"),
    "ha-form": ("POST", "/api/ha-bridge"),
    "off-form": ("POST", "/api/offline-keys"),
}

# (form id, control name) -> every attribute that changes what is submitted,
# how it is validated or how a password manager treats it.
CONTROLS = {
    ("auth-form", "admin_password"): {"type": "password", "required": "", "autocomplete": "current-password"},
    ("f", "did"): {"type": "text", "autocomplete": "off", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false"},
    ("f", "model"): {"type": "text", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false", "value": "xiaomi.router.rd08"},
    ("f", "vendor"): {"type": "text", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false", "value": "xiaomi"},
    ("f", "mac"): {"type": "text", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false"},
    ("f", "source_host"): {"type": "text", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false"},
    ("f", "miot_key"): {"type": "password", "autocomplete": "new-password"},
    ("f", "token"): {"type": "password", "autocomplete": "new-password"},
    ("f", "luci_password"): {"type": "password", "autocomplete": "new-password"},
    ("f", "bound"): {"type": "checkbox"},
    ("ble-form", "enabled"): {"type": "checkbox", "checked": "", "switch": ""},
    ("ble-form", "local_ble_enabled"): {"type": "checkbox", "checked": "", "switch": ""},
    ("ble-form", "esphome_enabled"): {"type": "checkbox", "switch": "", "checked": ""},
    ("ble-form", "rssi_min"): {"type": "number", "required": "", "inputmode": "numeric", "min": "-120", "max": "-30", "step": "1", "value": "-95"},
    ("ble-form", "keepalive_s"): {"type": "number", "required": "", "inputmode": "numeric", "min": "30", "max": "600", "step": "1", "value": "60"},
    ("ble-form", "offline_s"): {"type": "number", "required": "", "inputmode": "numeric", "min": "300", "max": "7200", "step": "1", "value": "7200"},
    ("ble-form", "mesh_enabled"): {"type": "checkbox", "switch": ""},
    ("ble-form", "mesh_proxy_rssi_min"): {"type": "number", "required": "", "inputmode": "numeric", "min": "-110", "max": "-30", "step": "1", "value": "-85"},
    ("ble-form", "mesh_reconnect_s"): {"type": "number", "required": "", "inputmode": "numeric", "min": "10", "max": "300", "step": "1", "value": "30"},
    ("ble-form", "mesh_proxy_filter"): {"type": "text", "autocomplete": "off", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false", "maxlength": "64"},
    ("ble-form", "mesh_prov_enabled"): {"type": "checkbox", "switch": ""},
    ("ha-form", "enabled"): {"type": "checkbox", "switch": ""},
    ("ha-form", "host"): {"type": "text", "autocomplete": "off", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false", "maxlength": "253"},
    ("ha-form", "port"): {"type": "number", "required": "", "inputmode": "numeric", "min": "1", "max": "65535", "step": "1", "value": "1883"},
    ("ha-form", "username"): {"type": "text", "autocomplete": "username", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false", "maxlength": "128"},
    ("ha-form", "password"): {"type": "password", "autocomplete": "new-password", "maxlength": "256"},
    ("ha-form", "tls"): {"type": "checkbox", "switch": ""},
    ("ha-form", "discovery_prefix"): {"type": "text", "required": "", "autocomplete": "off", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false", "maxlength": "64", "pattern": "[A-Za-z0-9_-]{1,64}", "value": "homeassistant"},
    ("ha-form", "topic_prefix"): {"type": "text", "required": "", "autocomplete": "off", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false", "maxlength": "64", "pattern": "[A-Za-z0-9_-]{1,64}", "value": "xiaomihub"},
    ("link-form", "enabled"): {"type": "checkbox", "switch": ""},
    ("link-form", "host"): {"type": "text", "autocomplete": "off", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false", "maxlength": "253"},
    ("link-form", "tcp_port"): {"type": "number", "required": "", "inputmode": "numeric", "min": "0", "max": "65535", "step": "1", "value": "18089"},
    ("link-form", "socket_path"): {"type": "text", "autocomplete": "off", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false", "maxlength": "103"},
    ("link-form", "key"): {"type": "password", "autocomplete": "new-password", "maxlength": "256"},
    ("link-form", "require_auth_on_unix"): {"type": "checkbox", "switch": ""},
    ("link-form", "clear_key"): {"type": "checkbox"},
    ("off-form", "offline_mode"): {"type": "checkbox", "switch": ""},
    ("off-form", "offline_standalone_primary"): {"type": "checkbox", "switch": ""},
    ("off-form", "geek_auto_login"): {"type": "checkbox", "switch": ""},
    ("off-form", "region"): {"type": "text", "maxlength": "8", "value": "cn", "autocomplete": "off", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false"},
    ("off-form", "net_key"): {"type": "password", "maxlength": "32", "autocomplete": "new-password"},
    ("off-form", "app_key"): {"type": "password", "maxlength": "32", "autocomplete": "new-password"},
    ("off-form", "iv_index"): {"type": "text", "maxlength": "10", "autocomplete": "off", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false"},
    ("off-form", "uni_address"): {"type": "number", "inputmode": "numeric", "min": "1", "max": "32767", "step": "1", "value": "1"},
    ("off-form", "import_json"): {"type": "text", "maxlength": "524288", "autocomplete": "off", "autocorrect": "off", "autocapitalize": "none", "spellcheck": "false"},
    ("off-form", "clear_keys"): {"type": "checkbox"},
}

# button id -> (enclosing form id, type)
BUTTONS = {
    "auth-btn": ("auth-form", "submit"),
    "id-save": ("f", "submit"),
    "reload": ("f", "button"),
    "mesh-reset": ("f", "button"),
    "show-auth": ("f", "button"),
    "ble-save": ("ble-form", "submit"),
    "ble-reload": ("ble-form", "button"),
    "link-save": ("link-form", "submit"),
    "link-reload": ("link-form", "button"),
    "ha-save": ("ha-form", "submit"),
    "ha-reload": ("ha-form", "button"),
    "off-qr-btn": ("off-form", "button"),
    "off-passcode-btn": ("off-form", "button"),
    "off-ota-btn": ("off-form", "button"),
    "off-save": ("off-form", "submit"),
    "off-reload": ("off-form", "button"),
    "logout-btn": (None, "button"),
    "geek-btn": (None, "button"),
    "diag-copy": (None, "button"),
    "pw-auth": ("auth-form", "button"),
    "pw-key": ("f", "button"),
    "pw-tok": ("f", "button"),
    "pw-luci": ("f", "button"),
    "pw-link": ("link-form", "button"),
    "pw-ha": ("ha-form", "button"),
    "pw-net": ("off-form", "button"),
    "pw-app": ("off-form", "button"),
}

# Script: every element it looks up, every listener it adds, every request it
# makes and every response field it reads.
SELECTORS = frozenset({
    "#auth-box", "#auth-btn", "#auth-form", "#auth-msg", "#auth-pwd",
    "#ble-enabled", "#ble-form", "#ble-gw-mode", "#ble-ka", "#ble-local-en",
    "#ble-msg", "#ble-off", "#ble-reload", "#ble-rssi", "#ble-save",
    "#ble-status", "#diag-copy", "#esp-enabled", "#esp-proxies", "#f", "#flags",
    "#geek-btn", "#ha-disc", "#ha-enabled", "#ha-form", "#ha-host", "#ha-msg",
    "#ha-pass", "#ha-port", "#ha-reload", "#ha-save", "#ha-status", "#ha-tls",
    "#ha-topic", "#ha-user", "#hdr-auth", "#hdr-role", "#id-save",
    "#link-clear-key", "#link-enabled", "#link-form", "#link-host", "#link-key",
    "#link-msg", "#link-port", "#link-reload", "#link-save", "#link-sock",
    "#link-status", "#link-unix-auth", "#logout-btn", "#mesh-enabled",
    "#mesh-filter", "#mesh-flags", "#mesh-prov-enabled", "#mesh-reconn",
    "#mesh-reset", "#mesh-rssi", "#mesh-status", "#msg",
    "#off-appkey", "#off-clear", "#off-form", "#off-geek-auto", "#off-iv",
    "#off-json", "#off-mode", "#off-msg", "#off-netkey", "#off-ota-btn",
    "#off-passcode-btn", "#off-qr-box", "#off-qr-btn", "#off-qr-canvas",
    "#off-region", "#off-reload", "#off-save", "#off-status", "#off-uni",
    "#off-promote", "#reload", "#show-auth", "#tile-ble", "#tile-ble-sub",
    "#tile-ha", "#tile-ha-sub", "#tile-id", "#tile-id-sub", "#tile-role",
    "#tile-role-sub", "#toast", "[name=bound]",
})
NAME_LOOP = "['did','model','vendor','mac','source_host']"
SECRET_LOOP = "['miot_key','token','luci_password']"
EVENTS = frozenset({
    ("#auth-form", "submit"), ("#ble-form", "submit"), ("#ble-reload", "click"),
    ("#diag-copy", "click"), ("#f", "submit"), ("#geek-btn", "click"),
    ("#ha-enabled", "change"), ("#ha-form", "submit"), ("#ha-host", "input"),
    ("#ha-reload", "click"), ("#link-clear-key", "change"),
    ("#link-enabled", "change"), ("#link-form", "submit"), ("#link-host", "input"),
    ("#link-key", "input"), ("#link-port", "input"), ("#link-reload", "click"),
    ("#link-sock", "input"), ("#logout-btn", "click"), ("#mesh-reset", "click"),
    ("#off-form", "submit"), ("#off-ota-btn", "click"),
    ("#off-passcode-btn", "click"), ("#off-qr-btn", "click"),
    ("#off-reload", "click"), ("#reload", "click"), ("#show-auth", "click"),
})
FETCH_CALLS = (
    "fetch('/api/state')",
    "fetch('/api/ble-gateway')",
    "fetch('/api/ha-bridge')",
    "fetch('/api/unihome-link')",
    "fetch('/api/offline-keys')",
    "fetch('/api/bootstrap')",
    "fetch(apiUrl(path),o)",
    "fetch('/cgi-bin/luci/api/xqsystem/login_challenge'",
    "fetch('/cgi-bin/luci/api/xqsystem/login',{",
    "fetch(apiUrl('/api/offline-qr'),{",
)
RESPONSE_FIELDS = frozenset({
    "authed_count", "ble", "ble_key_count", "bleak_available", "bound", "cap_detected",
    "catalog_count", "central_bt_connected", "clients", "code", "commands_rx", "connected",
    "db_present", "devices", "did", "discovery_prefix", "enabled", "entities_discovered",
    "error", "esphome_adv_tx", "esphome_configured", "esphome_conflict",
    "esphome_connected", "esphome_enabled", "esphome_proxies_text",
    "events_sent", "frames_tx", "gateway_mode", "gateway_mode_effective",
    "geek_auto_login", "geek_cached_count", "geek_ui_port", "gw_role", "ha",
    "has_key", "has_luci_password", "has_mesh_keys", "has_password",
    "has_token", "host", "hub_lan", "identity", "join_gate", "keepalive_s",
    "keepalives_sent", "lan_ip", "link", "live_primary_ip", "local_ble_enabled",
    "mesh_cmds_sent", "mesh_dev_count", "mesh_enabled", "mesh_error",
    "mesh_events_sent", "mesh_keys_ready", "mesh_keys_source",
    "mesh_prov_count", "mesh_prov_enabled", "mesh_prov_error",
    "mesh_prov_stage", "mesh_proxy_connected", "mesh_proxy_count",
    "mesh_proxy_filter", "mesh_proxy_rssi", "mesh_proxy_rssi_min",
    "mesh_reason", "mesh_reconnect_s", "mesh_role", "mesh_rule_count",
    "mesh_rx_pdus", "mesh_tx_pdus", "mesh_unprov_count", "msg", "offline",
    "offline_mode", "offline_s", "offline_standalone_primary", "ota_staged",
    "pack_version", "passcode", "port", "production_host", "published", "qr_rows",
    "require_auth_on_unix", "rssi_min", "running", "scanner_active",
    "scanner_error", "scanner_frames_tx", "session_id", "socket_path", "status",
    "tcp_port", "tls", "token", "topic_prefix", "url", "username", "warning",
})
# The four POST payload objects the script builds, key by key, in order.
PAYLOAD_KEYS = (
    "enabled", "gateway_mode", "local_ble_enabled", "esphome_enabled",
    "esphome_proxies_text", "rssi_min", "keepalive_s", "offline_s",
    "mesh_enabled",
    "mesh_prov_enabled", "mesh_proxy_rssi_min", "mesh_reconnect_s",
    "mesh_proxy_filter",
    "enabled", "host", "port", "username", "password", "tls",
    "discovery_prefix", "topic_prefix",
    "enabled", "host", "tcp_port", "socket_path", "key", "clear_key",
    "require_auth_on_unix",
    "offline_mode", "offline_standalone_primary", "geek_auto_login",
    "net_key", "app_key", "iv_index", "uni_address", "import_json",
    "clear_keys",
)
# Status-code handling, in source order: 0 logs in, 401 asks for the admin
# password, 403 and 503 are refusals the Mesh reset reports as failures.
STATUS_TESTS = (
    "j.code===401", "r.ok", "j.code!==403", "j.code!==503", "r.ok", "j.code!==0", "r.ok", "j.code===0", "r.ok",
)
# The login hash and the stok URL helper are security code: byte-frozen.
FROZEN_FUNCTIONS = {
    "sha256Hex": "a7b149b16b0da33483c489d151ed5e346b0c7b3bcb2f272f9fe8082e9025ae3b",
    "apiUrl": "b220417c525ce1432d71927188b66a804d9882c7091fc60b4839613ec92ccac0",
}
# Text other modules (test_luci_shim*, scripts) look for in the served page.
PAGE_MUST_CONTAIN = (
    "填写身份", "重置 Mesh", "identity/current", "管理密码",
    'name="did"', 'name="luci_password"', "ble-enabled", "mesh-enabled",
    "/api/ble-gateway", "/api/ha-bridge", "/api/unihome-link", "/api/save", "/api/mesh-reset",
    "/api/bootstrap",
)
# "XiaomiHub" is the factory admin password: it must never be on the page.
PAGE_MUST_NOT_CONTAIN = ("allow_production", "XiaomiHub", "100000001")


def _module_str_const(name: str, path: Path = SHIM) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == name for t in node.targets
        ):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} not found in {path.relative_to(ROOT)}")


def identity_html() -> str:
    return _module_str_const("IDENTITY_HTML", VIEWS)


def home_html() -> str:
    return _module_str_const("HOME_HTML", SHIM)


class _Page(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids = []
        self.forms = {}
        self.controls = {}
        self.buttons = {}
        self.label_for = []
        self.urls = []
        self.tags = []
        self.described = []
        self.fields = []
        self._form = None
        self._in_script = False
        self._in_style = False
        self.script = ""
        self.style = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append(tag)
        if "id" in a:
            self.ids.append(a["id"])
        if a.get("aria-describedby"):
            self.described.extend(a["aria-describedby"].split())
        for key in ("src", "href", "action", "poster", "data", "srcset", "content"):
            if key in a and a[key] is not None and tag != "meta":
                self.urls.append((tag, key, a[key]))
        if tag == "script":
            self._in_script = True
        elif tag == "style":
            self._in_style = True
        elif tag == "form":
            self._form = a.get("id")
            self.forms[a.get("id")] = ((a.get("method") or "").upper(), a.get("action"))
        elif tag == "label" and a.get("for"):
            self.label_for.append(a["for"])
        elif tag == "input":
            self.fields.append((a.get("id"), a.get("type"), a.get("name")))
            attrs_kept = {
                k: (v if v is not None else "")
                for k, v in a.items()
                if k in {
                    "type", "required", "autocomplete", "autocorrect",
                    "autocapitalize", "spellcheck", "inputmode", "min", "max",
                    "step", "maxlength", "pattern", "value", "checked", "switch",
                }
            }
            self.controls[(self._form, a.get("name"))] = attrs_kept
        elif tag == "button":
            self.buttons[a.get("id")] = (self._form, a.get("type"))

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_script:
            self.script += data
        elif self._in_style:
            self.style += data


def parse(page: str) -> _Page:
    p = _Page()
    p.feed(page)
    p.close()
    return p


class IdentityPageContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = identity_html()
        cls.p = parse(cls.page)

    # -- markup ---------------------------------------------------------
    def test_ids_are_the_old_ids_plus_only_the_allowed_new_ones(self):
        ids = self.p.ids
        self.assertEqual(len(ids), len(set(ids)), "duplicate id")
        self.assertEqual(OLD_IDS - set(ids), set(), "ids removed")
        self.assertEqual(set(ids) - OLD_IDS - ALLOWED_NEW_IDS, set(), "ids added")

    def test_forms_keep_method_and_action(self):
        self.assertEqual(self.p.forms, FORMS)

    def test_form_controls_keep_name_type_required_autocomplete_and_limits(self):
        self.assertEqual(set(self.p.controls), set(CONTROLS))
        for key, want in CONTROLS.items():
            with self.subTest(control=key):
                self.assertEqual(self.p.controls[key], want)

    def test_buttons_keep_their_form_and_type(self):
        self.assertEqual(self.p.buttons, BUTTONS)

    def test_no_allow_production_control_and_no_real_identifier(self):
        for text in PAGE_MUST_NOT_CONTAIN:
            self.assertNotIn(text, self.page)

    def test_text_other_tests_and_scripts_look_for_is_still_served(self):
        for text in PAGE_MUST_CONTAIN:
            self.assertIn(text, self.page)

    def test_single_script_block_and_msg_target_for_identity_page_snippet(self):
        # identity_page() appends one script that writes into #msg.
        self.assertEqual(self.page.count("<script>"), 1)
        self.assertEqual(self.page.count("</script>"), 1)
        self.assertIn("msg", self.p.ids)
        self.assertEqual(self.p.tags.count("html"), 1)
        self.assertEqual(self.page.count("</body>"), 1)

    # -- script ---------------------------------------------------------
    def test_script_looks_up_only_elements_that_exist_and_the_same_ones(self):
        js = self.p.script
        found = {
            sel for sel in re.findall(r"'(#[a-z][a-z0-9-]*|\[name=[a-z_]+\])'", js)
            if sel not in {"#fff", "#000"}
        }
        self.assertEqual(found, SELECTORS)
        for sel in found:
            if sel.startswith("#"):
                self.assertIn(sel[1:], self.p.ids, sel)
        self.assertIn(NAME_LOOP, js)
        self.assertIn(SECRET_LOOP, js)
        names = {n for (form, n) in CONTROLS if form == "f"}
        for name in ("did", "model", "vendor", "mac", "source_host",
                     "bound", "miot_key", "token", "luci_password"):
            self.assertIn(name, names)

    def test_script_listeners_unchanged(self):
        got = set(re.findall(r"on\('([^']+)','(\w+)'", self.p.script))
        self.assertEqual(got, EVENTS)

    def test_script_requests_unchanged(self):
        js = self.p.script
        calls = re.findall(r"fetch\([^\n;]*", js)
        self.assertEqual(len(calls), len(FETCH_CALLS))
        for want, got in zip(FETCH_CALLS, calls, strict=True):
            self.assertIn(want, got)
        self.assertEqual(js.count("method:'POST'"), 4)
        self.assertEqual(js.count("headers:{'Content-Type':'application/json'}"), 3)
        self.assertIn("JSON.stringify({username:'admin',nonce,password:hash})", js)
        self.assertIn("JSON.stringify(body)", js)
        self.assertIn("sessionStorage.getItem('xh_stok')", js)
        self.assertIn("sessionStorage.setItem('xh_stok',stok)", js)

    def test_script_reads_and_writes_the_same_fields(self):
        js = self.p.script
        got_fields = set(re.findall(r"\b(?:s|b|st|hs|ls|bs|h|l|j|o|n)\.(\w+)", js)) - {
            "getAttribute", "hidden", "textContent",
        }
        self.assertEqual(got_fields, RESPONSE_FIELDS)
        payload_blocks = re.findall(r"const payload=\{[^}]+\}", js)
        self.assertEqual(len(payload_blocks), 4)
        got_keys = tuple(k for blk in payload_blocks for k in re.findall(r"(\w+):", blk))
        self.assertEqual(got_keys, PAYLOAD_KEYS)
        self.assertEqual(
            tuple(re.findall(r"j\.code===\d+|j\.code!==\d+|r\.ok", js)), STATUS_TESTS
        )

    def test_login_hash_and_stok_helper_are_byte_identical(self):
        js = self.p.script
        for name, digest in FROZEN_FUNCTIONS.items():
            start = js.index("function " + name)
            end = js.index("\n}\n", start) + 3
            self.assertEqual(
                hashlib.sha256(js[start:end].encode()).hexdigest(), digest, name
            )

    # -- nothing from outside -------------------------------------------
    def test_nothing_is_loaded_from_outside(self):
        for tag, key, val in self.p.urls:
            if key == "action":
                self.assertTrue(val.startswith("/") and not val.startswith("//"), val)
            else:
                self.assertFalse(re.match(r"(?i)\s*(?:[a-z][a-z0-9+.-]*:|//)", val), (tag, key, val))
        for blob in (self.p.style, self.page):
            self.assertNotRegex(blob, r"(?i)url\(\s*['\"]?\s*(?:[a-z][a-z0-9+.-]*:|//)")
            self.assertNotRegex(blob, r"(?i)@import")
        self.assertNotRegex(self.page, r"(?i)https?://")
        self.assertNotRegex(self.page, r"(?i)\b(?:src|href)\s*=\s*[\"']?\s*(?:https?:)?//")
        self.assertNotIn("<link", self.page)
        self.assertNotIn("<iframe", self.page)
        self.assertNotIn("<img", self.page)
        self.assertNotRegex(self.p.script, r"(?i)\bimport\s*\(|importScripts|new\s+WebSocket|XMLHttpRequest")
        # The only network calls in the script are the eight listed above.
        self.assertEqual(self.p.script.count("fetch("), len(FETCH_CALLS))

    def test_page_stays_under_the_size_limit(self):
        self.assertLess(len(self.page.encode("utf-8")), PAGE_LIMIT)

    def test_basic_document_shape(self):
        self.assertTrue(self.page.lstrip().startswith("<!DOCTYPE html>"))
        self.assertIn('<html lang="zh-CN">', self.page)
        self.assertIn('<meta charset="utf-8">', self.page)
        self.assertIn('name="viewport"', self.page)


def _luminance(color: str) -> float:
    r, g, b = (int(color.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4))

    def lin(c):
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def _ratio(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _expand(color: str) -> str:
    return "#" + "".join(c * 2 for c in color[1:]) if len(color) == 4 else color


class IdentityPagePolishTests(unittest.TestCase):
    """What the restyle promises: labels, focus, dark mode, contrast."""

    @classmethod
    def setUpClass(cls):
        cls.page = identity_html()
        cls.p = parse(cls.page)

    def test_every_control_has_a_label_for_it(self):
        ids = set(self.p.ids)
        self.assertEqual(len(self.p.label_for), len(set(self.p.label_for)))
        for lid in self.p.label_for:
            self.assertIn(lid, ids, lid)
        for cid, _ctype, name in self.p.fields:
            with self.subTest(control=name):
                self.assertIsNotNone(cid, "control without id")
                self.assertIn(cid, self.p.label_for)

    def test_described_by_points_at_real_hints(self):
        for hid in self.p.described:
            self.assertIn(hid, self.p.ids, hid)

    def test_focus_ring_dark_mode_and_reduced_motion_are_styled(self):
        css = self.p.style
        self.assertIn(":focus-visible", css)
        self.assertIn("prefers-color-scheme: dark", css)
        self.assertIn("prefers-reduced-motion", css)
        self.assertIn("color-scheme: light dark", css)
        self.assertIn("@media (max-width:", css)
        self.assertNotIn("outline: none", css)
        self.assertNotIn("outline: 0", css)

    def test_css_escapes_survive_the_python_string(self):
        # IDENTITY_HTML is a plain (non-raw) string: "\\2713" written with one
        # backslash turns into an octal escape and a stray digit.
        css = self.p.style
        self.assertIn("\\2713", css)
        self.assertIn("\\26A0", css)
        self.assertNotRegex(self.page, r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]")

    def test_palette_meets_wcag_aa_in_light_and_dark(self):
        css = self.p.style
        blocks = re.findall(r":root \{([^}]*)\}", css)
        self.assertEqual(len(blocks), 2, "one light and one dark :root block")
        text_pairs = (
            ("text", "card"), ("text", "bg"), ("text", "soft"),
            ("muted", "card"), ("muted", "bg"), ("muted", "soft"),
            ("ink", "accent"), ("accent", "card"), ("accent", "bg"),
            ("ok", "ok-bg"), ("err", "err-bg"), ("err", "card"),
            ("warn", "warn-bg"),
        )
        ui_pairs = (("edge", "card"), ("track", "card"), ("focus", "card"),
                    ("focus", "bg"), ("accent", "card"))
        for scheme, block in zip(("light", "dark"), blocks, strict=True):
            vars_ = {
                k: _expand(v.strip())
                for k, v in re.findall(r"--([a-z-]+):\s*(#[0-9a-fA-F]{3,6})", block)
            }
            for fg, bg in text_pairs:
                with self.subTest(scheme=scheme, pair=(fg, bg)):
                    self.assertGreaterEqual(_ratio(vars_[fg], vars_[bg]), 4.5)
            for fg, bg in ui_pairs:
                with self.subTest(scheme=scheme, pair=(fg, bg)):
                    self.assertGreaterEqual(_ratio(vars_[fg], vars_[bg]), 3.0)

    def test_topbar_pills_share_uniform_box_and_hidden_is_not_overridden(self):
        css = self.p.style
        self.assertIn("[hidden]{display:none!important}", css)
        self.assertNotIn("\n.warn{", css)
        self.assertIn("p.warn{", css)
        self.assertRegex(
            css,
            r"\.top-acts \.badge,\.top-acts button\.sm\{[^}]*\bblock-size:30px\b[^}]*\bmargin:0\b",
        )


class HomePortalAndBootstrapTests(unittest.TestCase):
    """Contracts for HOME_HTML gateway portal, UX elements, and /api/bootstrap."""

    def test_home_html_portal_card_is_compact_self_contained_and_safe(self):
        page = home_html()
        self.assertLess(len(page.encode("utf-8")), 3072)
        self.assertIn("<title>小米路由器</title>", page)
        self.assertIn("进入中枢管理台 (/identity)", page)
        self.assertIn("极客版自动化面板 (:18086)", page)
        self.assertIn("2026 elvin-li", page)
        self.assertIn("严禁任何商业用途与代码修改", page)
        self.assertIn("prefers-color-scheme:dark", page)
        self.assertNotRegex(page, r"(?i)https?://")
        for forbidden in PAGE_MUST_NOT_CONTAIN:
            self.assertNotIn(forbidden, page)

    def test_identity_ux_elements_and_clipboard_fallback_present(self):
        page = identity_html()
        for marker in (
            "position:sticky",
            "中枢角色与主网关",
            "身份与云状态",
            "BLE / Mesh 设备与扫描源",
            "Home Assistant 联动",
            "复制诊断摘要",
            "快速部署向导",
            "Path A",
            "Path B",
            "navigator.clipboard",
            "execCommand('copy')",
            "退出会话",
            "打开极客版 (:18086)",
            "<details",
            'class="pw-btn"',
            'id="toast"',
            "/api/bootstrap",
        ):
            self.assertIn(marker, page)

    def test_bootstrap_endpoint_returns_1rtt_sanitized_state_and_enforces_not_via_luci(self):
        import importlib.util
        import json
        import os
        import tempfile
        from http.client import HTTPConnection
        from threading import Thread

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            ident = Path(tmp) / "ident"
            root.mkdir()
            ident.mkdir()
            for name in ("hub.yaml", "platform.conf"):
                (root / name).write_bytes((ROOT / name).read_bytes())
            (ident / "dinfo.json").write_text(
                json.dumps({"did": "1990000423", "model": "xiaomi.router.rd08", "mac": "02:00:00:00:04:23", "bound": False}),
                encoding="utf-8",
            )
            (ident / "secrets.json").write_text("{}\n", encoding="utf-8")
            old_env = {k: os.environ.get(k) for k in ("IDENTITY_DIR", "XIAOMIHUB_ROOT", "XH_OFFLINE")}
            try:
                os.environ["IDENTITY_DIR"] = str(ident)
                os.environ["XIAOMIHUB_ROOT"] = str(root)
                os.environ["XH_OFFLINE"] = "1"
                spec = importlib.util.spec_from_file_location("luci_shim_boot_test", SHIM)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                httpd = mod.BoundedHTTPServer(("127.0.0.1", 0), mod.Handler)
                t = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
                t.start()
                try:
                    conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=3)
                    conn.request("GET", "/api/bootstrap")
                    resp = conn.getresponse()
                    raw = resp.read()
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.getheader("Cache-Control"), "no-store")
                    data = json.loads(raw)
                    self.assertIs(data.get("ok"), True)
                    for key in ("identity", "ble", "hub_lan", "ha", "link", "offline"):
                        self.assertIn(key, data)
                    self.assertEqual(data["identity"]["did"], "1990000423")
                    self.assertNotIn("luci_password", data["identity"])
                    self.assertNotIn('"password"', json.dumps(data))

                    conn.request("GET", "/cgi-bin/luci/api/bootstrap")
                    resp2 = conn.getresponse()
                    err = json.loads(resp2.read())
                    self.assertEqual(resp2.status, 200)
                    self.assertEqual(err.get("code"), 401)
                    conn.close()
                finally:
                    httpd.shutdown()
                    httpd.server_close()
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
