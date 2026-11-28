"""Coverage gate: every operation in info.json needs a typed input and output model, a sanitised live success
mock (fixtures/live/<op>.json), error mocks for 401, 403, 404 and 429 (fixtures/live/errors/<op>.<status>.json,
each labelled live or synthetic), and an offline test that calls it."""
from __future__ import annotations

import json
import re

from conftest import REPO
from dfo_v2.typed import INPUT_MODELS, OPERATION_MODELS

FIX = REPO / "fixtures" / "live"
OPS = [o["operation"] for o in json.loads((REPO / "info.json").read_text())["operations"]]
ERROR_SOURCES = ("live", "synthetic")


def _test_text() -> str:
    return "\n".join(p.read_text() for p in (REPO / "tests").glob("test_*.py")
                     if p.name != "test_operation_coverage.py")


def test_every_operation_has_typed_input_and_output_models():
    missing = [op for op in OPS if op not in OPERATION_MODELS or op not in INPUT_MODELS]
    assert not missing, "no typed model for: " + ", ".join(missing)


def test_every_operation_has_a_live_success_mock():
    missing = [op for op in OPS if not (FIX / (op + ".json")).exists()]
    assert not missing, "no fixtures/live mock for: " + ", ".join(missing)


def test_every_operation_has_error_mocks_for_401_403_404_429():
    problems = []
    for op in OPS:
        for status in (401, 403, 404, 429):
            path = FIX / "errors" / ("%s.%d.json" % (op, status))
            if not path.exists():
                problems.append("%s: no %s" % (op, path.name))
                continue
            data = json.loads(path.read_text())
            if not data.get("error") or data.get("status") != status:
                problems.append("%s: error mock must carry status %d and error text" % (op, status))
            if data.get("source") not in ERROR_SOURCES:
                problems.append("%s: source must be live or synthetic" % op)
    assert not problems, "\n".join(problems)


def test_every_operation_is_called_by_an_offline_test():
    text = _test_text()
    untested = [op for op in OPS
                if not re.search(r"ops\.%s\(|OPERATIONS\[\"%s\"\]|\"%s\"" % (op, op, op), text)]
    assert not untested, "no offline test calls: " + ", ".join(untested)
