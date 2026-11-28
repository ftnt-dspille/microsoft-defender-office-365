"""Offline test fixtures for the Microsoft Defender for Office 365 connector.

Stubs the FortiSOAR connector SDK modules, registers the repo root as the importable package dfo_v2, and starts
tests/fake_graph.py on a loopback port that the connector's login and Graph base point at.
"""
from __future__ import annotations

import importlib
import logging
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

saved_configs: list = []


def _stub(name, **attrs):
    if name in sys.modules:
        return sys.modules[name]
    mod = types.ModuleType(name)
    mod.__dict__.update(attrs)
    sys.modules[name] = mod
    return mod


class ConnectorError(Exception):
    pass


class Connector:
    pass


def get_logger(name):
    return logging.getLogger(name)


_stub("connectors")
_stub("connectors.core")
_stub("connectors.core.connector", ConnectorError=ConnectorError, get_logger=get_logger, Connector=Connector)
_stub("connectors.core.utils",
      update_connnector_config=lambda name, version, config, config_id: saved_configs.append(
          {"connector_name": name, "connector_version": version, "config_id": config_id}))

pkg = types.ModuleType("dfo_v2")
pkg.__path__ = [str(REPO)]
sys.modules["dfo_v2"] = pkg

import fake_graph  # noqa: E402

from dfo_v2 import auth  # noqa: E402


@pytest.fixture(scope="session")
def server():
    srv, base = fake_graph.start()
    yield srv, base
    srv.shutdown()


@pytest.fixture
def fake(server, monkeypatch):
    _srv, base = server
    fake_graph.STATE.reset()
    monkeypatch.setattr(auth, "LOGIN_HOST", base)
    monkeypatch.setattr(auth, "GRAPH_BASE", base + "/v1.0")
    saved_configs.clear()
    return fake_graph.STATE


@pytest.fixture
def config():
    return {"tenant_id": fake_graph.TENANT, "client_id": "app-client-id",
            "client_secret": fake_graph.GOOD_SECRET, "verify_ssl": True, "timeout": 10}


@pytest.fixture
def ops():
    return importlib.import_module("dfo_v2.operations")


@pytest.fixture
def connector_info():
    return {"connector_name": "microsoft-defender-office-365-v2", "connector_version": "2.0.0", "config_id": "cfg-1"}
