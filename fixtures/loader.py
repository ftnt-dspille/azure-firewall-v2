"""Import the connector standalone: stub the FortiSOAR SDK and expose the hyphenated directory as ``azfw``.

Used by the offline tests and by tools/capture_firewall.py. Nothing here touches the network.
"""
from __future__ import annotations

import logging
import sys
import types
from pathlib import Path

CONNECTOR_DIR = Path(__file__).resolve().parent.parent


def _stub_sdk() -> None:
    if "connectors" in sys.modules:
        return

    class ConnectorError(Exception):
        pass

    class Connector:
        pass

    connectors = types.ModuleType("connectors")
    connectors.__path__ = []
    core = types.ModuleType("connectors.core")
    core.__path__ = []
    connector_mod = types.ModuleType("connectors.core.connector")
    connector_mod.ConnectorError = ConnectorError
    connector_mod.Connector = Connector
    connector_mod.get_logger = lambda name: logging.getLogger(name)
    core.connector = connector_mod
    connectors.core = core
    sys.modules["connectors"] = connectors
    sys.modules["connectors.core"] = core
    sys.modules["connectors.core.connector"] = connector_mod


def load_connector():
    """Return the ``azfw`` package (the connector package) with its submodules importable."""
    _stub_sdk()
    if "azfw" not in sys.modules:
        package = types.ModuleType("azfw")
        package.__path__ = [str(CONNECTOR_DIR)]
        sys.modules["azfw"] = package
    import importlib
    importlib.import_module("azfw.typed")
    return sys.modules["azfw"]
