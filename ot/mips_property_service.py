"""Compatibility alias for ``ot.mips.property_service``."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

_ROOT = _Path(__file__).resolve().parents[1]
for _p in (_ROOT / "lib", _ROOT / "ot", _ROOT):
    if str(_p) not in _sys.path:
        _sys.path.insert(0, str(_p))

from ot.mips import property_service as _impl

_sys.modules[__name__] = _impl
