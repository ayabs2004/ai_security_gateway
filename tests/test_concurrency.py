import threading
from integration.langchain_tools import delete_customer_tool
from integration.session import AgentSession, use_session


def test_concurrent_sessions_do_not_share_role():
    """Régression : CURRENT_USER_ROLE / DECISION_LOG étaient des globaux partagés."""
    results, errors = {"admin": [], "employee": []}, []
    barrier = threading.Barrier(2)

    def worker(role, user):
        session = AgentSession(user, role, f"sess-{role}")
        barrier.wait()
        try:
            for i in range(15):
                with use_session(session):
                    out = delete_customer_tool.invoke({"customer_id": i})
                results[role].append(out[0])
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=("admin", "admin_01")),
               threading.Thread(target=worker, args=("employee", "employee_17"))]
    [t.start() for t in threads]; [t.join() for t in threads]
    assert not errors
    assert set(results["employee"]) == {"⛔"}                       # jamais de fuite de privilèges
    assert all(r in {"🟡", "⛔"} for r in results["admin"]) and "🟡" in results["admin"]


def test_each_session_has_its_own_decision_log():
    a, b = AgentSession("admin_01", "admin", "a"), AgentSession("employee_17", "employee", "b")
    with use_session(a):
        delete_customer_tool.invoke({"customer_id": 1})
    with use_session(b):
        delete_customer_tool.invoke({"customer_id": 2})
    assert [d["arguments"]["customer_id"] for d in a.decision_log] == [1]
    assert [d["arguments"]["customer_id"] for d in b.decision_log] == [2]


def test_behavior_state_is_thread_safe():
    from datetime import datetime, timezone
    from firewall.velocity import BehaviorState
    st, now = BehaviorState(), datetime(2026, 9, 28, 10, tzinfo=timezone.utc)

    def hammer():
        for _ in range(200):
            st.record_call("u", now); st.record_tool("u", "get_invoice", now)

    ts = [threading.Thread(target=hammer) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert st.record_call("u", now)["count_in_window"] == 1601
