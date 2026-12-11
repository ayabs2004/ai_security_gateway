import pytest
from firewall.models import Decision
from firewall import risk_engine as re_
from firewall.risk_engine import Signal, combine, anomaly_points, score_to_level


def test_hard_block_overrides_everything():
    score, decision, _ = combine([Signal("a", 0, "x", hard_block=True), Signal("b", 5, "y")])
    assert (score, decision) == (100, Decision.BLOCK)


@pytest.mark.parametrize("points,expected,monitored", [
    (0, Decision.ALLOW, False), (29, Decision.ALLOW, False),
    (30, Decision.ALLOW, True), (59, Decision.ALLOW, True),
    (60, Decision.CONFIRM, False), (79, Decision.CONFIRM, False),
    (80, Decision.BLOCK, False), (250, Decision.BLOCK, False),
])
def test_thresholds(points, expected, monitored):
    score, decision, mon = combine([Signal("s", points, "")])
    assert decision == expected and mon == monitored and score <= 100


def test_signals_accumulate():
    _, d1, _ = combine([Signal("a", 35, "")])
    _, d2, _ = combine([Signal("a", 35, ""), Signal("b", 30, "")])
    assert d1 == Decision.ALLOW and d2 == Decision.CONFIRM


def test_floor_raises_low_score_to_confirm():
    assert combine([Signal("t", 5, ""), Signal("f", 0, "", floor=Decision.CONFIRM)])[1] == Decision.CONFIRM


def test_floor_never_downgrades_a_block():
    assert combine([Signal("t", 90, ""), Signal("f", 0, "", floor=Decision.CONFIRM)])[1] == Decision.BLOCK


def test_anomaly_points_scale():
    assert anomaly_points(None) == 0 and anomaly_points(0.49) == 0
    assert 0 < anomaly_points(0.6) < anomaly_points(1.0) == re_.ANOMALY_POINTS_MAX


def test_levels():
    assert score_to_level(10).value == "LOW" and score_to_level(45).value == "MEDIUM"
    assert score_to_level(70).value == "HIGH" and score_to_level(90).value == "CRITICAL"


def test_response_lists_all_reasons_not_just_the_first(call):
    """Avant : cascade de return -> une seule raison. Maintenant : toutes."""
    from datetime import timedelta
    from tests.conftest import NIGHT
    for i in range(3):
        call("employee_17", "employee", "get_customer", now=NIGHT + timedelta(seconds=i), customer_id=i)
    r = call("employee_17", "employee", "send_email", now=NIGHT + timedelta(seconds=4),
             to="x@evil.com", subject="s", body="b")
    assert {"behavioral_anomaly", "external_destination", "velocity_burst"} <= {s.signal for s in r.signals}
    assert r.decision.value == "BLOCK" and r.risk_score == 100


def test_score_between_0_and_100(call):
    r = call("employee_17", "employee", "get_invoice", invoice_id=1)
    assert 0 <= r.risk_score <= 100


def test_first_legitimate_use_of_a_sensitive_tool_goes_to_a_human_not_a_block(call):
    """Calibrage : un admin qui utilise pour la 1re fois un outil HIGH (delete_user) doit obtenir
    CONFIRM. Une anomalie seule ne doit pas suffire à bloquer ; il faut un 2e signal indépendant."""
    r = call("admin_01", "admin", "delete_user", user_id="employee_99")
    assert r.anomaly_score > 0.9 and r.decision.value == "CONFIRM"


def test_anomaly_plus_independent_signal_can_block(call):
    from tests.conftest import NIGHT
    r = call("employee_17", "employee", "send_email", now=NIGHT, to="x@evil.com", subject="s", body="b")
    assert r.decision.value == "BLOCK"
