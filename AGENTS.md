# XiaomiHub & Related Home Assistant Integration Standards

When working on Home Assistant integrations or HA-facing Python modules from this workspace:

1. **Latest HA Docs & Core Source First — Minimum Floor `2026.9.0`**:
   - Always read the latest Home Assistant Developer Documentation (`https://developers.home-assistant.io/`) and inspect the installed Home Assistant Core source (`homeassistant` package in the active Python environment) before designing, writing, or refactoring integration code.
   - Set minimum supported HA version to **`2026.9.0`** in `hacs.json` (`"homeassistant": "2026.9.0"`), `README.md`, and floor/hygiene tests. Never add `"homeassistant"` to `manifest.json` (`hassfest` forbids unknown keys; keep keys sorted after `"domain"` and `"name"`).
   - Use HA `2026.9+` native APIs directly (`ConfigEntry[RuntimeData]` / `entry.runtime_data`, `async_forward_entry_setups`, `has_entity_name = True`, `translation_key`, `EntityDescription`, `VacuumActivity`, `AlarmControlPanelState`, `FanEntityFeature.TURN_ON`/`TURN_OFF`, `StatisticMeanType` & `unit_class`, `StaticPathConfig`, `homeassistant.helpers.*`, static relative imports without event-loop `importlib.import_module`) and remove pre-`2026.9` compatibility shims.

2. **Organize Same-Type `.py` Modules as Python Subpackages**:
   - In HA integrations (`custom_components/<domain>/`), keep root contract files (`__init__.py`, `manifest.json`, `config_flow.py`, `const.py`, `diagnostics.py`, `strings.json`, `services.yaml`, `translations/`, `brand/`, thin platform modules) at the component root and group same-type internal modules into Python subpackages with `__init__.py` (e.g., `core/`, `ws/`, `ecosystems/`, `bridges/`, `ai/`, `protocol/`, `mesh/`, `migration/`).
   - Apply the same package-organization discipline across multi-file Python subsystems in this repository (`lan/`, `mesh/`, `ot/`, `scripts/`) so related modules live in cohesive directory packages rather than sprawling flat lists.
