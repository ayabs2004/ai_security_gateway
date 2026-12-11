"""Le MÊME contrat de sécurité doit tenir sur le backend mémoire et sur le backend Redis (fakeredis)."""
import os
import threading
import time
from datetime import datetime, timedelta, timezone

import fakeredis
import pytest
import redis

import config
from api import chat_sessions
from firewall import confirmations, redis_client, velocity
from firewall.confirmations import ConfirmationError

T0 = datetime(2026, 9, 28, 10, 0, tzinfo=timezone.utc)


REAL_REDIS = os.environ.get("GATEWAY_TEST_REDIS_URL")   # ex. redis://localhost:6379/15 : rejoue tout sur un VRAI Redis


@pytest.fixture
def server():
    if REAL_REDIS:
        redis.Redis.from_url(REAL_REDIS, decode_responses=True).flushdb()
        return None
    return fakeredis.FakeServer()


def fake(server):
    if REAL_REDIS:
        return redis.Redis.from_url(REAL_REDIS, decode_responses=True)
    return fakeredis.FakeRedis(server=server, decode_responses=True)


class Broken:
    """Client Redis injoignable."""
    def __getattr__(self, name):
        def boom(*a, **k):
            raise redis.ConnectionError("redis down")
        return boom


# ============================================================ vélocité & séquences

@pytest.fixture(params=["memory", "redis"])
def behavior(request, server):
    return velocity.BehaviorState() if request.param == "memory" else velocity.RedisBehaviorState(fake(server))


def test_velocity_counts_and_expires(behavior):
    for i in range(velocity.VELOCITY_BURST_THRESHOLD):
        r = behavior.record_call("u", T0 + timedelta(seconds=i))
    assert r["is_burst"] and r["count_in_window"] == velocity.VELOCITY_BURST_THRESHOLD
    later = T0 + timedelta(seconds=velocity.VELOCITY_WINDOW_SECONDS + 30)
    assert behavior.record_call("u", later) == {"is_burst": False, "count_in_window": 1}


def test_users_are_independent(behavior):
    for _ in range(5):
        behavior.record_call("a", T0)
    assert behavior.record_call("b", T0)["count_in_window"] == 1


def test_sequence_matches_only_when_current_call_completes_it_then_purges(behavior):
    assert not behavior.record_tool("u", "get_customer", T0)["matched"]
    assert not behavior.record_tool("u", "get_customer", T0)["matched"]
    assert behavior.record_tool("u", "get_customer", T0)["matched"]
    assert not behavior.record_tool("u", "get_customer", T0)["matched"]     # purgé : pas d'alerte collante


def test_sequence_order_is_kept_when_timestamps_are_identical(behavior):
    behavior.record_tool("u", "get_customer", T0)
    behavior.record_tool("u", "update_customer", T0)
    assert behavior.record_tool("u", "export_database", T0)["matched"]
    behavior.record_tool("v", "export_database", T0)
    behavior.record_tool("v", "update_customer", T0)
    assert not behavior.record_tool("v", "get_customer", T0)["matched"]     # ordre inverse : pas de match


def test_old_calls_outside_the_window_do_not_count(behavior):
    behavior.record_tool("u", "get_customer", T0)
    behavior.record_tool("u", "get_customer", T0)
    late = T0 + timedelta(seconds=velocity.SEQUENCE_WINDOW_SECONDS + 5)
    assert not behavior.record_tool("u", "get_customer", late)["matched"]


def test_reset_clears_everything(behavior):
    behavior.record_call("u", T0)
    behavior.reset()
    assert behavior.record_call("u", T0)["count_in_window"] == 1


def test_redis_velocity_is_shared_between_instances_and_survives_restart(server):
    a, b = velocity.RedisBehaviorState(fake(server)), velocity.RedisBehaviorState(fake(server))
    a.record_call("u", T0); b.record_call("u", T0); a.record_call("u", T0)
    assert b.record_call("u", T0)["is_burst"]                # 4 appels répartis sur 2 instances
    restarted = velocity.RedisBehaviorState(fake(server))     # « redémarrage » : nouvel objet, même Redis
    assert restarted.record_call("u", T0)["count_in_window"] == 5


def test_redis_sequence_spans_instances(server):
    a, b = velocity.RedisBehaviorState(fake(server)), velocity.RedisBehaviorState(fake(server))
    a.record_tool("u", "get_invoice", T0)
    b.record_tool("u", "get_customer", T0)
    assert a.record_tool("u", "export_database", T0)["matched"]


def test_redis_velocity_is_thread_safe(server):
    st = velocity.RedisBehaviorState(fake(server))
    def hammer():
        for _ in range(40):
            st.record_call("u", T0)
    ts = [threading.Thread(target=hammer) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert st.record_call("u", T0)["count_in_window"] == 321


def test_redis_keys_expire(server):
    r = fake(server)
    velocity.RedisBehaviorState(r).record_call("u", T0)
    assert 0 < r.ttl("gw:vel:u") <= velocity.VELOCITY_WINDOW_SECONDS * 2


def test_resilient_state_falls_back_to_memory_and_recovers(server):
    primary = velocity.RedisBehaviorState(Broken())
    st = velocity.ResilientBehaviorState(primary, velocity.BehaviorState())
    for _ in range(velocity.VELOCITY_BURST_THRESHOLD):
        r = st.record_call("u", T0)
    assert st.degraded and r["is_burst"]                      # la détection continue, en local
    primary._client = fake(server)                            # Redis revient
    assert st.record_call("u", T0)["count_in_window"] == 1 and not st.degraded


def test_build_state_selects_backend(monkeypatch, server):
    monkeypatch.setattr(config, "REDIS_URL", None)
    assert isinstance(velocity.build_state(), velocity.BehaviorState)
    monkeypatch.setattr(config, "REDIS_URL", "redis://example:6379/0")
    assert isinstance(velocity.build_state(), velocity.ResilientBehaviorState)


# ============================================================ confirmations

def pending_kwargs(user="employee_42", session="s1"):
    return dict(user_id=user, user_role="sales_rep", session_id=session, tool="delete_customer",
                arguments={"customer_id": 3}, destination=None, confirmation_prompt="ok ?", risk_level="HIGH",
                risk_score=70, rule_triggered="destructive_operation_requires_confirmation", reason="test")


@pytest.fixture(params=["memory", "redis"])
def make_store(request, server):
    def build(ttl=None):
        if request.param == "memory":
            return confirmations.ConfirmationStore(ttl=ttl)
        return confirmations.RedisConfirmationStore(fake(server), ttl=ttl)
    return build


def test_confirmation_roundtrip_and_single_use(make_store):
    s = make_store()
    created = s.create(**pending_kwargs())
    assert s.get("s1").token == created.token
    assert s.resolve("s1", "employee_42").arguments == {"customer_id": 3}
    with pytest.raises(ConfirmationError) as e:
        s.resolve("s1", "employee_42")
    assert e.value.code == "not_found"


def test_only_the_owner_can_resolve_and_the_intruder_does_not_consume_it(make_store):
    s = make_store()
    s.create(**pending_kwargs())
    with pytest.raises(ConfirmationError) as e:
        s.resolve("s1", "someone_else")
    assert e.value.code == "forbidden"
    assert s.get("s1") is not None
    assert s.resolve("s1", "employee_42")


def test_expired_confirmation_reports_expired_then_is_gone(make_store, monkeypatch):
    s = make_store(ttl=1)
    s.create(**pending_kwargs())
    real = time.time
    monkeypatch.setattr(confirmations.time, "time", lambda: real() + 10)
    with pytest.raises(ConfirmationError) as e:
        s.resolve("s1", "employee_42")
    assert e.value.code == "expired"
    assert s.get("s1") is None


def test_get_hides_expired(make_store, monkeypatch):
    s = make_store(ttl=1)
    s.create(**pending_kwargs())
    real = time.time
    monkeypatch.setattr(confirmations.time, "time", lambda: real() + 10)
    assert s.get("s1") is None


def test_one_pending_per_session_and_clear(make_store):
    s = make_store()
    s.create(**pending_kwargs(session="a")); s.create(**pending_kwargs(session="b"))
    s.clear("a")
    assert s.get("a") is None and s.get("b") is not None
    s.clear()
    assert s.get("b") is None


def test_redis_confirmation_created_on_one_instance_is_approved_on_another(server):
    a = confirmations.RedisConfirmationStore(fake(server))
    b = confirmations.RedisConfirmationStore(fake(server))
    a.create(**pending_kwargs())
    assert b.resolve("s1", "employee_42").tool == "delete_customer"
    with pytest.raises(ConfirmationError):
        a.resolve("s1", "employee_42")                         # déjà consommée ailleurs : pas de rejeu


def test_redis_simultaneous_approvals_only_one_wins(server):
    stores = [confirmations.RedisConfirmationStore(fake(server)) for _ in range(10)]
    stores[0].create(**pending_kwargs())
    wins, errors = [], []
    barrier = threading.Barrier(10)

    def approve(st):
        barrier.wait()
        try:
            wins.append(st.resolve("s1", "employee_42"))
        except ConfirmationError as exc:
            errors.append(exc.code)

    ts = [threading.Thread(target=approve, args=(st,)) for st in stores]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert len(wins) == 1 and errors == ["not_found"] * 9


def test_redis_confirmation_fails_closed_when_redis_is_down():
    s = confirmations.RedisConfirmationStore(Broken())
    with pytest.raises(redis.ConnectionError):
        s.create(**pending_kwargs())
    with pytest.raises(redis.ConnectionError):
        s.resolve("s1", "employee_42")


def test_redis_confirmation_key_has_a_ttl(server):
    r = fake(server)
    confirmations.RedisConfirmationStore(r, ttl=60).create(**pending_kwargs())
    assert 0 < r.ttl("gw:confirm:s1") <= 60 + confirmations.RedisConfirmationStore.GRACE_SECONDS


# ============================================================ sessions de chat

@pytest.fixture(params=["memory", "redis"])
def session_store(request, server):
    return chat_sessions.MemorySessionStore() if request.param == "memory" else chat_sessions.RedisSessionStore(fake(server))


def test_session_belongs_to_its_creator(session_store):
    session_store.get_or_create("s", "alice")
    session_store.get_or_create("s", "alice")
    with pytest.raises(chat_sessions.SessionForbidden):
        session_store.get_or_create("s", "bob")
    with pytest.raises(chat_sessions.SessionForbidden):
        session_store.check_owner("s", "bob")


def test_history_persists_across_turns_and_delete_resets(session_store):
    s = session_store.get_or_create("s", "alice")
    with s.lock:
        s.history.append({"role": "user", "content": "salut"})
    s2 = session_store.get_or_create("s", "alice")
    with s2.lock:
        assert s2.history == [{"role": "user", "content": "salut"}]
    session_store.delete("s")
    assert session_store.get_or_create("s", "bob").owner == "bob"      # supprimée : libre à nouveau


def test_redis_history_is_shared_between_instances(server):
    a, b = chat_sessions.RedisSessionStore(fake(server)), chat_sessions.RedisSessionStore(fake(server))
    sa = a.get_or_create("s", "alice")
    with sa.lock:
        sa.history.append({"role": "user", "content": "instance A"})
    sb = b.get_or_create("s", "alice")
    with sb.lock:
        assert sb.history[-1]["content"] == "instance A"
        sb.history.append({"role": "assistant", "content": "instance B"})
    with sa.lock:
        assert [m["content"] for m in sa.history] == ["instance A", "instance B"]


def test_redis_session_lock_excludes_concurrent_turns(server, monkeypatch):
    monkeypatch.setattr(config, "CHAT_LOCK_WAIT_SECONDS", 0.3)
    a, b = chat_sessions.RedisSessionStore(fake(server)), chat_sessions.RedisSessionStore(fake(server))
    sa, sb = a.get_or_create("s", "alice"), b.get_or_create("s", "alice")
    with sa.lock:
        with pytest.raises(chat_sessions.SessionBusy):
            sb.lock.__enter__()
    with sb.lock:               # libéré : la seconde instance peut maintenant passer
        pass


def test_redis_session_lock_is_released_on_error(server):
    st = chat_sessions.RedisSessionStore(fake(server))
    s = st.get_or_create("s", "alice")
    with pytest.raises(RuntimeError):
        with s.lock:
            raise RuntimeError("l'agent a planté")
    with s.lock:
        pass


def test_redis_session_does_not_release_someone_elses_lock(server, monkeypatch):
    r = fake(server)
    st = chat_sessions.RedisSessionStore(r)
    s = st.get_or_create("s", "alice")
    with s.lock:
        r.set("gw:chatlock:s", "jeton-d-un-autre")             # le verrou a expiré et été repris ailleurs
    assert r.get("gw:chatlock:s") == "jeton-d-un-autre"


def test_redis_history_is_capped(server, monkeypatch):
    monkeypatch.setattr(config, "CHAT_MAX_HISTORY_MESSAGES", 4)
    st = chat_sessions.RedisSessionStore(fake(server))
    s = st.get_or_create("s", "alice")
    with s.lock:
        s.history.extend({"role": "user", "content": str(i)} for i in range(10))
    with st.get_or_create("s", "alice").lock as l:
        assert [m["content"] for m in l.session.history] == ["6", "7", "8", "9"]


# ============================================================ API de bout en bout sur Redis

@pytest.fixture
def redis_api(server, monkeypatch):
    from fastapi.testclient import TestClient
    from api import main
    r = fake(server)
    redis_client.set_client(r)
    monkeypatch.setattr(config, "REDIS_URL", "redis://fake:6379/0")
    monkeypatch.setattr(velocity, "state", velocity.ResilientBehaviorState(velocity.RedisBehaviorState(r), velocity.BehaviorState()))
    monkeypatch.setattr(confirmations, "store", confirmations.RedisConfirmationStore(r))
    monkeypatch.setattr(chat_sessions, "store", chat_sessions.RedisSessionStore(r))
    monkeypatch.setattr(main, "velocity_state", velocity.state)
    with TestClient(main.app) as c:
        yield c, r
    redis_client.set_client(None)


def test_api_uses_redis_for_velocity_and_reports_it_in_health(redis_api):
    client, r = redis_api
    hdr = {"X-API-Key": "demo-employee-17"}
    for _ in range(4):
        resp = client.post("/check", json={"agent_id": "t", "tool_name": "get_invoice"}, headers=hdr)
    assert "velocity_burst" in {s["signal"] for s in resp.json()["signals"]}
    assert r.exists("gw:vel:employee_17")
    health = client.get("/health").json()["state"]
    assert health == {"backend": "redis", "redis": "ok", "velocity_degraded": False}


def test_api_rejects_oversized_session_id(redis_api):
    client, _ = redis_api
    r = client.post("/chat/confirm", json={"session_id": "x" * 500, "approve": True}, headers={"X-API-Key": "demo-employee-17"})
    assert r.status_code == 400


def test_api_fails_closed_with_503_when_redis_is_down_for_sessions(redis_api, monkeypatch):
    client, _ = redis_api
    monkeypatch.setattr(chat_sessions, "store", chat_sessions.RedisSessionStore(Broken()))
    r = client.post("/chat/confirm", json={"session_id": "abc", "approve": True}, headers={"X-API-Key": "demo-employee-17"})
    assert r.status_code == 503


def test_memory_mode_health_reports_memory_backend():
    from fastapi.testclient import TestClient
    from api import main
    with TestClient(main.app) as c:
        assert c.get("/health").json()["state"]["backend"] == "memory"
