#!/usr/bin/env python3
"""Compatibility entrypoint for ``ot.pack.dnssd_bridge``."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

_ROOT = _Path(__file__).resolve().parents[1]
for _p in (_ROOT / "lib", _ROOT / "ot", _ROOT):
    if str(_p) not in _sys.path:
        _sys.path.insert(0, str(_p))

from ot.pack import dnssd_bridge as _impl

if __name__ == "__main__":
    raise SystemExit(_impl.main(_sys.argv[1:]))
_sys.modules[__name__] = _impl
