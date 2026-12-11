import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest

sys.path.append(str(Path(__file__).resolve().parents[1]))

DAY = datetime(2026, 9, 28, 10, 0, tzinfo=timezone.utc)
NIGHT = datetime(2026, 9, 28, 3, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def clean_state(tmp_path, monkeypatch):
    """Chaque test démarre avec un état vierge : base temporaire, compteurs vides,
    aucune confirmation en attente, horloge fixée sur une heure ouvrée."""
    from db import storage
    from firewall import confirmations, service, auth
    from firewall.anomaly import detector
    from firewall.velocity import state
    from integration import erp_tools

    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "test.db")
    monkeypatch.delenv("GATEWAY_API_KEYS", raising=False)
    storage.init_db()
    state.reset()
    confirmations.store.clear()
    erp_tools.reset_state()
    auth.reload_registry()
    detector.retrain()
    service.set_clock(lambda: DAY)
    yield
    service.set_clock(None)


@pytest.fixture
def call():
    """call(user, role, tool, now=DAY, destination=None, **args) -> FirewallResponse"""
    from firewall.engine import evaluate
    from firewall.models import ToolRequest

    def _call(user, role, tool, now=DAY, destination=None, **arguments):
        return evaluate(ToolRequest(user_id=user, agent_id="test", tool_name=tool, user_role=role,
                                    arguments=arguments, destination=destination), now=now)
    return _call


def signals(resp):
    return {s.signal for s in resp.signals}


@pytest.fixture
def pii_ok():
    from dlp.detector import pii_available
    if not pii_available():
        pytest.skip("Presidio / modèle spaCy français non installés")
