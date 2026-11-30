#!/usr/bin/env python3
"""Backward-compatible entrypoint alias forwarding to `scripts/supervisor.py`."""
from __future__ import annotations

import sys
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from supervisor import (  # noqa: E402,F401
    CentralTcpSplice,
    UdpLanRelay,
    log,
    main as _supervisor_main,
)

USAGE = """usage: apple_supervisor.py   (takes no arguments)
Unified in-container supervisor for xiaomihub Apple container."""


def main(argv: list[str] | None = None) -> int:
    return _supervisor_main(argv, prog="apple_supervisor.py", usage_text=USAGE)


if __name__ == "__main__":
    raise SystemExit(main())
