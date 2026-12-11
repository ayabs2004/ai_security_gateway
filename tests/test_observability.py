import json

import pytest
from fastapi.testclient import TestClient

import observability
from api import main
from db import storage

ADMIN = "demo-admin-01"
MGR = "demo-manager-05"
EMP = "demo-employee-17"


@pytest.fixture
def client():
    with TestClient(main.app) as c:
        main._sessions.clear()
        yield c


def h(key, **extra):
    return {"X-API-Key": key, **extra}


def _last_event():
    return storage.get_recent_events(1)[0]


def test_response_header_equals_logged_trace_id(client):
    r = client.post("/check", json={"agent_id": "t", "tool_name": "get_invoice"},
                    headers=h(EMP, **{"X-Request-ID": "client-trace-0001"}))
    assert r.status_code == 200
    assert r.headers["X-Request-ID"] == "client-trace-0001"
    assert r.json()["trace_id"] == "client-trace-0001"
    assert _last_event()["trace_id"] == "client-trace-0001"


def test_generated_trace_id_matches_body_and_db(client):
    r = client.post("/check", json={"agent_id": "t", "tool_name": "get_invoice"}, headers=h(EMP))
    tid = r.headers["X-Request-ID"]
    assert tid and r.json()["trace_id"] == tid and _last_event()["trace_id"] == tid
    assert r.json()["request_id"] != tid       # request_id = décision, trace_id = requête HTTP


@pytest.mark.parametrize("hostile", ["x\nFAKE LOG LINE", "a" * 200, "<script>alert(1)</script>", "short"])
def test_unsafe_incoming_trace_id_is_replaced(client, hostile):
    r = client.post("/check", json={"agent_id": "t", "tool_name": "get_invoice"},
                    headers=h(EMP, **{"X-Request-ID": hostile.replace("\n", " ")}))
    assert r.headers["X-Request-ID"] != hostile
    assert observability._SAFE_ID.match(r.headers["X-Request-ID"])


def test_decision_carries_and_persists_model_versions(client):
    r = client.post("/check", json={"agent_id": "t", "tool_name": "get_invoice"}, headers=h(EMP)).json()
    mv = r["model_versions"]
    assert {"gateway", "injection_rules", "injection_ml", "anomaly", "risk_engine", "policies"} <= set(mv)
    assert mv["injection_ml"].startswith("injection-lr-")
    assert mv["anomaly"].startswith("anomaly-")
    assert json.loads(_last_event()["model_versions"]) == mv


def test_decision_log_line_is_json_with_versions(client, caplog):
    import logging
    with caplog.at_level(logging.INFO, logger="gateway.decision"):
        client.post("/check", json={"agent_id": "t", "tool_name": "get_invoice"}, headers=h(EMP))
    line = json.loads(next(rec.getMessage() for rec in caplog.records if rec.name == "gateway.decision"))
    assert {"request_id", "trace_id", "latency_ms", "risk_score", "reasons", "model_versions"} <= set(line)


def test_anomaly_version_changes_after_retrain(client):
    before = client.get("/health").json()["model_versions"]["anomaly"]
    import time; time.sleep(1.1)   # la version contient l'horodatage à la seconde
    assert client.post("/admin/retrain", headers=h(ADMIN)).status_code == 200
    assert client.get("/health").json()["model_versions"]["anomaly"] != before


def test_health_and_stats_expose_versions(client):
    assert "model_versions" in client.get("/health").json()
    assert "model_versions" in client.get("/stats", headers=h(MGR)).json()


def test_versions_change_when_rules_change(monkeypatch):
    from firewall import risk_engine
    observability._static = None
    a = observability.model_versions()["risk_engine"]
    monkeypatch.setitem(risk_engine.WEIGHTS, "velocity_burst", 56)
    observability._static = None
    assert observability.model_versions()["risk_engine"] != a
    monkeypatch.setitem(risk_engine.WEIGHTS, "velocity_burst", 55)
    observability._static = None


def test_quarantine_and_blocked_message_are_versioned(client):
    from firewall import service
    service.log_user_input_block("employee_17", "employee", "test", 80)
    ev = _last_event()
    assert ev["model_versions"] and json.loads(ev["model_versions"])["injection_ml"]
