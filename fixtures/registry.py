"""Which Azure Firewall mocks were not captured live, and why.

Every operation's success mock and its 400, 401, 403 and 404 status mocks are live captures (tools/capture_firewall.py
and the live run on the lab box). The 429 class is synthetic: ARM throttling cannot be provoked on demand, so
fixtures/synthetic/status/429.json follows the documented ARM throttling error shape.
"""
from __future__ import annotations

#: operation -> why its success mock is synthetic (none: every operation is captured live)
SYNTHETIC_OPS: dict[str, str] = {}

#: HTTP status -> why its error mock is synthetic (absent entries were captured live)
SYNTHETIC_STATUS: dict[str, str] = {
    "429": "ARM throttling cannot be provoked on demand; shape follows the documented TooManyRequests error",
}
