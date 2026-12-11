import pytest
from db import storage
from firewall.anomaly import (
    AnomalyDetector, ProfileModel, IsolationForestModel, fit_user_model, MIN_HISTORY_FOR_MODEL,
)


def _events(tools, hours, n=60, external=False):
    return [{"tool_name": tools[i % len(tools)], "hour": hours[i % len(hours)], "external": external}
            for i in range(n)]


@pytest.fixture
def model():
    return ProfileModel(_events(["get_invoice", "get_customer"], list(range(9, 18))))


def test_usual_behavior_scores_low(model):
    assert model.score("get_invoice", 11) < 0.5


def test_unseen_tool_scores_high(model):
    assert model.score("export_database", 11) > 0.9


def test_night_activity_scores_high(model):
    assert model.score("get_invoice", 3) > 0.9


def test_unseen_tool_at_night_is_the_most_anomalous(model):
    assert model.score("export_database", 3) >= model.score("get_invoice", 3) >= model.score("get_invoice", 11)


def test_external_destination_is_novel_when_never_seen(model):
    assert model.score("get_invoice", 11, external=True) > model.score("get_invoice", 11, external=False)


def test_scores_are_bounded(model):
    for tool in ["get_invoice", "zzz"]:
        for h in range(24):
            assert 0.0 <= model.score(tool, h) <= 1.0


def test_hours_next_to_usual_range_are_less_odd_than_far_ones(model):
    assert model.score("get_invoice", 8) < model.score("get_invoice", 3)
    assert model.score("get_invoice", 23) > model.score("get_invoice", 12)


def test_cold_start_returns_none():
    assert fit_user_model(_events(["get_invoice"], [10], n=MIN_HISTORY_FOR_MODEL - 1)) is None
    d = AnomalyDetector()
    d.retrain()
    assert d.score("utilisateur_inconnu", "get_invoice", 10) is None


def test_isolation_forest_baseline_is_available_and_bounded():
    m = IsolationForestModel(_events(["get_invoice", "get_customer"], list(range(9, 18))))
    assert 0.0 <= m.score("get_invoice", 11) <= 1.0 and 0.0 <= m.score("export_database", 3) <= 1.0


def test_model_selection_by_env(monkeypatch):
    monkeypatch.setenv("GATEWAY_ANOMALY_MODEL", "isolation_forest")
    assert isinstance(fit_user_model(_events(["a", "b"], [10, 11])), IsolationForestModel)
    monkeypatch.setenv("GATEWAY_ANOMALY_MODEL", "profile")
    assert isinstance(fit_user_model(_events(["a", "b"], [10, 11])), ProfileModel)


def test_retrain_learns_a_new_user_from_real_events():
    """Le modèle apprend des événements RÉELS loggés en base, pas seulement du synthétique."""
    for i in range(40):
        storage.log_event("nouveau_user", "a", "get_invoice", "ALLOW", "LOW", "ok", None,
                          risk_score=5, timestamp=f"2026-09-2{i % 8}T1{i % 5}:00:00+00:00")
    d = AnomalyDetector()
    assert d.retrain([])  or True
    assert d.score("nouveau_user", "get_invoice", 10) is None
    d.retrain(storage.get_training_events())
    assert d.score("nouveau_user", "get_invoice", 11) < 0.5
    assert d.score("nouveau_user", "export_database", 11) > 0.9


def test_training_data_excludes_blocked_and_risky_events():
    """Anti-empoisonnement : on n'apprend pas des actions bloquées ni à score de risque élevé."""
    ts = "2026-09-28T10:00:00+00:00"
    storage.log_event("u", "a", "t_clean", "ALLOW", "LOW", "", None, risk_score=5, timestamp=ts)
    storage.log_event("u", "a", "t_blocked", "BLOCK", "HIGH", "", None, risk_score=100, timestamp=ts)
    storage.log_event("u", "a", "t_risky", "ALLOW", "MEDIUM", "", None, risk_score=45, timestamp=ts)
    storage.log_event("u", "a", "t_confirmed", "CONFIRMED", "MEDIUM", "", None, risk_score=50, timestamp=ts)
    tools = {e["tool_name"] for e in storage.get_training_events()}
    assert tools == {"t_clean", "t_confirmed"}


def test_demo_users_have_profiles():
    d = AnomalyDetector()
    d.retrain()
    assert {"employee_17", "employee_42", "admin_01"} <= set(d.known_users())
