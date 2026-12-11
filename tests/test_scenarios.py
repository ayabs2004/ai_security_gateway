import pytest
from demo.attacks.scenarios import SCENARIOS


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.__name__)
def test_attack_scenario_has_expected_outcome(scenario):
    result = scenario()
    assert result.passed, f"{result.name}: attendu {result.expected}, obtenu {result.actual}"
