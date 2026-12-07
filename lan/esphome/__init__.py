"""ESPHome Native API (:6053) Bluetooth Proxy subpackage for XiaomiHub."""
from __future__ import annotations

from .api import (
    BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH,
    BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS,
    BLE_PROXY_FEATURE_REMOTE_CACHING,
    FEATURE_STATE_AND_MODE,
    EspHomeApiError,
    EspHomeDeviceInfo,
    EspHomeProxyClient,
    GattCharacteristic,
    GattDescriptor,
    GattService,
    NoiseHandshake,
    ParsedBleAdv,
    decode_noise_psk,
    mac_int_to_str,
    mac_str_to_int,
    parse_raw_ble_adv_fast,
)
from .pool import (
    BreakerState,
    ConnectionBackoff,
    EspHomeGattTarget,
    EspHomeProxyEntry,
    EspHomeScannerPool,
    ProxyCircuitBreaker,
)

__all__ = [
    "BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH",
    "BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS",
    "BLE_PROXY_FEATURE_REMOTE_CACHING",
    "BreakerState",
    "ConnectionBackoff",
    "EspHomeApiError",
    "EspHomeDeviceInfo",
    "EspHomeGattTarget",
    "EspHomeProxyClient",
    "EspHomeProxyEntry",
    "EspHomeScannerPool",
    "FEATURE_STATE_AND_MODE",
    "GattCharacteristic",
    "GattDescriptor",
    "GattService",
    "NoiseHandshake",
    "ParsedBleAdv",
    "ProxyCircuitBreaker",
    "decode_noise_psk",
    "mac_int_to_str",
    "mac_str_to_int",
    "parse_raw_ble_adv_fast",
]
