import time
import pytest
from firewall.confirmations import ConfirmationStore, ConfirmationError
from integration import erp_tools, langchain_tools as lt
from integration.langchain_tools import update_customer_tool
from integration.session import AgentSession, use_session


def _make(store, user="u1", session="s1"):
    return store.create(user_id=user, user_role="employee", session_id=session, tool="update_customer",
                        arguments={"customer_id": 1}, destination=None, confirmation_prompt="ok ?",
                        risk_level="MEDIUM", risk_score=20, rule_triggered=None, reason="r")


def test_only_the_owner_can_resolve():
    store = ConfirmationStore(); _make(store)
    with pytest.raises(ConfirmationError) as e:
        store.resolve("s1", "intrus")
    assert e.value.code == "forbidden"
    assert store.resolve("s1", "u1").tool == "update_customer"   # le propriétaire peut toujours


def test_single_use():
    store = ConfirmationStore(); _make(store)
    store.resolve("s1", "u1")
    with pytest.raises(ConfirmationError) as e:
        store.resolve("s1", "u1")
    assert e.value.code == "not_found"


def test_expiry():
    store = ConfirmationStore(ttl=0); _make(store); time.sleep(0.01)
    assert store.get("s1") is None
    _make(store); time.sleep(0.01)
    with pytest.raises(ConfirmationError) as e:
        store.resolve("s1", "u1")
    assert e.value.code == "expired"


def test_wrong_user_does_not_consume_the_confirmation():
    store = ConfirmationStore(); _make(store)
    with pytest.raises(ConfirmationError):
        store.resolve("s1", "intrus")
    assert store.get("s1") is not None


# --- Flux complet : CONFIRM = vraie pause -----------------------------------

def _trigger_update(session):
    with use_session(session):
        return update_customer_tool.invoke({"customer_id": 45, "field": "email", "value": "nouveau@dupont-sarl.fr"})


def test_confirm_pauses_and_does_not_execute():
    s = AgentSession("employee_42", "sales_rep", "sess-a")
    out = _trigger_update(s)
    assert "CONFIRMATION REQUISE" in out
    assert "nouveau@dupont-sarl.fr" not in erp_tools.get_customer(45)     # rien n'a été exécuté


def test_approve_executes():
    s = AgentSession("employee_42", "sales_rep", "sess-b")
    _trigger_update(s)
    outcome = lt.resolve_pending_confirmation(s, approve=True)
    assert outcome["executed"] and "nouveau@dupont-sarl.fr" in erp_tools.get_customer(45)
    assert s.decision_log[-1]["decision"] == "CONFIRMED"


def test_deny_never_executes():
    s = AgentSession("employee_42", "sales_rep", "sess-c")
    _trigger_update(s)
    outcome = lt.resolve_pending_confirmation(s, approve=False)
    assert not outcome["executed"] and "nouveau@dupont-sarl.fr" not in erp_tools.get_customer(45)


def test_another_user_cannot_approve():
    _trigger_update(AgentSession("employee_42", "sales_rep", "sess-d"))
    intrus = AgentSession("employee_08", "employee", "sess-d")
    with pytest.raises(ConfirmationError) as e:
        lt.resolve_pending_confirmation(intrus, approve=True)
    assert e.value.code == "forbidden"
    assert "nouveau@dupont-sarl.fr" not in erp_tools.get_customer(45)


def test_revalidation_blocks_if_role_was_downgraded():
    s = AgentSession("admin_01", "admin", "sess-e")
    with use_session(s):
        lt.delete_customer_tool.invoke({"customer_id": 9})
    s.role = "employee"                                    # rôle révoqué entre-temps
    outcome = lt.resolve_pending_confirmation(s, approve=True)
    assert not outcome["executed"] and "revalidation" in outcome["message"].lower()


def test_resolution_is_logged():
    from db.storage import get_recent_events
    s = AgentSession("employee_42", "sales_rep", "sess-f")
    _trigger_update(s)
    lt.resolve_pending_confirmation(s, approve=True)
    assert "CONFIRMED" in {e["decision"] for e in get_recent_events()}
