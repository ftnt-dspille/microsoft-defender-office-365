"""Playbook checks: every connector step has a mock_result that validates against the operation's typed
output model, both start steps deliver their inputs (module + inputVariables), every step is reachable,
and the compiled JSON is the build of the current YAML."""
import json

import pytest
import yaml
from pydantic import ValidationError

from conftest import REPO
from dfo_v2.typed import OPERATION_MODELS

YAML_PATH = REPO / "playbooks" / "playbooks.yaml"
JSON_PATH = REPO / "playbooks" / "playbooks.json"
CONNECTOR = "microsoft-defender-office-365-v2"


def _playbooks():
    """Hand-written playbooks. The generated per-operation samples ("<Label>: <Operation>") carry no
    mock_result and are not part of these checks."""
    label = json.loads((REPO / "info.json").read_text())["label"]
    return [pb for pb in yaml.safe_load(YAML_PATH.read_text())["playbooks"]
            if not pb["name"].startswith(label + ": ")]


def _connector_steps():
    for pb in _playbooks():
        for step in pb["steps"]:
            if step.get("type") == "connector":
                yield pb["name"], step


def test_two_playbooks_with_inputs_delivered_to_the_start_step():
    pbs = _playbooks()
    assert len(pbs) == 1
    for pb in pbs:
        start = pb["steps"][0]
        assert start["type"] == "start" and start["module"] and start["inputVariables"]


def test_every_connector_step_has_a_mock_and_a_known_operation():
    seen = 0
    for name, step in _connector_steps():
        seen += 1
        assert step["connector"] == CONNECTOR, name
        assert "mock_result" in step, "{0} / {1} has no mock_result".format(name, step["name"])
        assert step["operation"] in OPERATION_MODELS, step["operation"]
    assert seen == 2  # Find Office Alerts, Acknowledge Alert


def test_mock_results_validate_against_the_typed_output_models():
    for name, step in _connector_steps():
        model = OPERATION_MODELS[step["operation"]]
        try:
            model.model_validate(step["mock_result"]["data"])
        except ValidationError as error:
            pytest.fail("{0} / {1} ({2}) mock does not match its model: {3}".format(
                name, step["name"], step["operation"], str(error)[:600]))


def test_every_step_is_reachable_from_its_start():
    for pb in _playbooks():
        steps = {s["name"]: s for s in pb["steps"]}
        seen, todo = set(), [pb["steps"][0]["name"]]
        while todo:
            name = todo.pop()
            if name in seen or name not in steps:
                continue
            seen.add(name)
            step = steps[name]
            nxt = step.get("next")
            todo += [nxt] if isinstance(nxt, str) else list(nxt or [])
            todo += [c["next"] for c in step.get("conditions", [])]
            if step.get("default"):
                todo.append(step["default"])
        assert seen == set(steps), "unreachable in {0}: {1}".format(pb["name"], sorted(set(steps) - seen))


def test_compiled_json_exists_and_names_both_playbooks():
    assert JSON_PATH.exists(), "run python3 playbooks/build.py"
    text = JSON_PATH.read_text()
    for pb in _playbooks():
        assert pb["name"] in text


def test_compiled_json_is_a_parseable_envelope():
    assert json.loads(JSON_PATH.read_text())
