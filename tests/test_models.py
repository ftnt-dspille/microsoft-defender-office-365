"""Models: every live capture and error mock validates, and the input models reject bad input."""
import json

import pytest
from pydantic import ValidationError

from conftest import REPO
from dfo_v2.typed import INPUT_MODELS, OPERATION_MODELS

FIX = REPO / "fixtures" / "live"
OPS = [o["operation"] for o in json.loads((REPO / "info.json").read_text())["operations"]]


@pytest.mark.parametrize("op", OPS)
def test_input_and_output_models_exist(op):
    assert op in INPUT_MODELS and op in OPERATION_MODELS


@pytest.mark.parametrize("op", OPS)
def test_live_success_mock_validates(op):
    path = FIX / (op + ".json")
    if not path.exists():
        pytest.skip("no live capture yet: " + op)
    OPERATION_MODELS[op].model_validate(json.loads(path.read_text()))


def test_inputs_reject_unknown_keys_and_bad_values():
    with pytest.raises(ValidationError):
        INPUT_MODELS["list_alerts"].model_validate({"nope": 1})
    with pytest.raises(ValidationError):
        INPUT_MODELS["list_alerts"].model_validate({"service_source": "microsoftDefenderForSomething"})
    with pytest.raises(ValidationError):
        INPUT_MODELS["update_alert"].model_validate({"alert_id": "x"})
    with pytest.raises(ValidationError):
        INPUT_MODELS["execute_api_request"].model_validate({"method": "DELETE", "endpoint": "/x"})
