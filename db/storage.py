"""
Stockage SQLite : événements du firewall, scans DLP, incidents.

Les événements portent maintenant tout ce qu'il faut pour l'observabilité ET
pour entraîner le modèle de comportement sur de VRAIES données :
request_id, rôle, score de risque, signaux, latence, destination externe, heure.
"""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import config

DB_PATH = Path(config.DB_PATH) if config.DB_PATH else Path(__file__).parent / "events.db"

# Colonnes ajoutées après la v1 : migration automatique sur une base existante.
_EVENT_EXTRA_COLUMNS = {
    "request_id": "TEXT",
    "user_role": "TEXT",
    "risk_score": "INTEGER",
    "signals": "TEXT",
    "latency_ms": "REAL",
    "external_dest": "INTEGER DEFAULT 0",
    "monitored": "INTEGER DEFAULT 0",
    "trace_id": "TEXT",
    "model_versions": "TEXT",     # JSON : {injection_ml, anomaly, ...} au moment de la décision
}


# Colonnes des incidents ajoutées avec la corrélation (migration automatique d'une base existante).
# `cluster_key` identifie un scénario (utilisateur + 1re étape) : c'est la clé d'idempotence, ce qui
# fait qu'un incident qui grossit est MIS À JOUR au lieu d'être recréé à chaque événement.
_INCIDENT_EXTRA_COLUMNS = {
    "source": "TEXT DEFAULT 'analyst'",   # 'analyst' (logs) ou 'gateway' (événements corrélés)
    "scenario": "TEXT",
    "mitre_name": "TEXT",
    "evidence": "TEXT",
    "recommendations": "TEXT",
    "chain": "TEXT",
    "event_ids": "TEXT",
    "cluster_key": "TEXT",
    "first_seen": "TEXT",
    "last_seen": "TEXT",
    "updated_at": "TEXT",
}
_INCIDENT_JSON_COLUMNS = ("evidence", "recommendations", "chain", "event_ids")


@contextmanager
def _connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with _connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                user_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                decision TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                reason TEXT NOT NULL,
                rule_triggered TEXT
            )""")
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(events)")}
        for column, ddl in _EVENT_EXTRA_COLUMNS.items():
            if column not in existing:
                conn.execute(f"ALTER TABLE events ADD COLUMN {column} {ddl}")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS dlp_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                user_id TEXT NOT NULL,
                destination TEXT NOT NULL,
                total_entities INTEGER NOT NULL,
                sensitivity_score TEXT NOT NULL,
                action TEXT NOT NULL,
                reason TEXT NOT NULL
            )""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                incident_id TEXT NOT NULL,
                type TEXT NOT NULL,
                severity TEXT NOT NULL,
                mitre_id TEXT NOT NULL,
                user TEXT NOT NULL,
                ip TEXT NOT NULL,
                narrative TEXT NOT NULL
            )""")
        existing_inc = {row["name"] for row in conn.execute("PRAGMA table_info(incidents)")}
        for column, ddl in _INCIDENT_EXTRA_COLUMNS.items():
            if column not in existing_inc:
                conn.execute(f"ALTER TABLE incidents ADD COLUMN {column} {ddl}")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_cluster ON incidents(cluster_key)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_user ON events(user_id, id)")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def log_event(user_id: str, agent_id: str, tool_name: str, decision: str,
              risk_level: str, reason: str, rule_triggered: str | None,
              *, request_id: str | None = None, user_role: str | None = None,
              risk_score: int | None = None, signals: list | None = None,
              latency_ms: float | None = None, external_dest: bool = False,
              monitored: bool = False, timestamp: str | None = None,
              trace_id: str | None = None, model_versions: dict | None = None) -> None:
    with _connect() as conn:
        conn.execute(
            """INSERT INTO events (timestamp, user_id, agent_id, tool_name, decision,
                                   risk_level, reason, rule_triggered, request_id, user_role,
                                   risk_score, signals, latency_ms, external_dest, monitored,
                                   trace_id, model_versions)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (timestamp or _now(), user_id, agent_id, tool_name, decision, risk_level, reason,
             rule_triggered, request_id, user_role, risk_score,
             json.dumps(signals or [], ensure_ascii=False), latency_ms,
             int(external_dest), int(monitored), trace_id,
             json.dumps(model_versions, ensure_ascii=False) if model_versions else None),
        )


def get_recent_events(limit: int = 50) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_training_events(min_events_hint: int = 0) -> list[dict]:
    """Événements 'propres' utilisables pour apprendre le comportement normal.

    On n'apprend JAMAIS d'un BLOCK, ni d'un ALLOW à score de risque élevé :
    sinon un attaquant pourrait, en persistant, faire glisser le profil de sa
    victime vers son propre comportement ("model poisoning" par dérive lente).
    Les actions confirmées par un humain (CONFIRMED) sont retenues.
    """
    with _connect() as conn:
        rows = conn.execute(
            """SELECT timestamp, user_id, tool_name, external_dest FROM events
               WHERE decision = 'CONFIRMED'
                  OR (decision = 'ALLOW' AND COALESCE(risk_score, 0) < 30)"""
        ).fetchall()
    return [dict(r) for r in rows]


def get_stats() -> dict:
    with _connect() as conn:
        def count(where: str = "") -> int:
            return conn.execute(f"SELECT COUNT(*) FROM events {where}").fetchone()[0]
        avg_latency = conn.execute("SELECT AVG(latency_ms) FROM events WHERE latency_ms IS NOT NULL").fetchone()[0]
        return {
            "total_events": count(),
            "blocked": count("WHERE decision='BLOCK'"),
            "confirmed": count("WHERE decision='CONFIRM'"),
            "allowed": count("WHERE decision='ALLOW'"),
            "monitored": count("WHERE monitored=1"),
            "incidents": conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
            "correlated_incidents": conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE source = 'gateway'").fetchone()[0],
            "avg_latency_ms": round(avg_latency, 2) if avg_latency is not None else None,
        }


def log_dlp_event(user_id: str, destination: str, total_entities: int,
                  sensitivity_score: str, action: str, reason: str) -> None:
    with _connect() as conn:
        conn.execute(
            """INSERT INTO dlp_events (timestamp, user_id, destination, total_entities,
                                       sensitivity_score, action, reason)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (_now(), user_id, destination, total_entities, sensitivity_score, action, reason),
        )


def get_recent_dlp_events(limit: int = 50) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM dlp_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def log_incident(incident_id: str, type_: str, severity: str, mitre_id: str,
                 user: str, ip: str, narrative: str) -> None:
    with _connect() as conn:
        conn.execute(
            """INSERT INTO incidents (timestamp, incident_id, type, severity, mitre_id, user, ip, narrative)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (_now(), incident_id, type_, severity, mitre_id, user, ip, narrative),
        )


def _decode_incident(row: sqlite3.Row) -> dict:
    d = dict(row)
    for col in _INCIDENT_JSON_COLUMNS:
        raw = d.get(col)
        if isinstance(raw, str):
            try:
                d[col] = json.loads(raw)
            except ValueError:
                d[col] = None
    d["source"] = d.get("source") or "analyst"
    return d


def get_recent_incidents(limit: int = 50) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM incidents ORDER BY COALESCE(updated_at, timestamp) DESC, id DESC LIMIT ?",
                            (limit,)).fetchall()
    return [_decode_incident(r) for r in rows]


def get_incident(incident_id: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE incident_id = ? ORDER BY id DESC LIMIT 1",
                           (incident_id,)).fetchone()
    return _decode_incident(row) if row else None


def get_user_events(user_id: str, since_iso: str, limit: int = 500) -> list[dict]:
    """Derniers événements d'un utilisateur depuis `since_iso`, du plus ancien au plus récent."""
    with _connect() as conn:
        rows = conn.execute(
            """SELECT * FROM (SELECT * FROM events WHERE user_id = ? AND timestamp >= ?
                              ORDER BY id DESC LIMIT ?) ORDER BY id ASC""",
            (user_id, since_iso, limit)).fetchall()
    return [dict(r) for r in rows]


def get_users_with_notable_events(since_iso: str) -> list[str]:
    """Utilisateurs ayant au moins un événement autre qu'un ALLOW banal depuis `since_iso`."""
    with _connect() as conn:
        rows = conn.execute(
            """SELECT DISTINCT user_id FROM events
               WHERE timestamp >= ? AND (decision != 'ALLOW' OR monitored = 1)""", (since_iso,)).fetchall()
    return [r["user_id"] for r in rows]


def upsert_correlated_incident(incident: dict) -> dict:
    """Crée ou met à jour l'incident identifié par `cluster_key`.

    Retourne {"incident_id", "created", "changed"} : `changed` est False si le contenu (étapes,
    gravité) est identique — dans ce cas RIEN n'est réécrit (idempotence, et on ne pique pas une
    narration LLM déjà produite pour la remplacer par le gabarit).
    """
    now = _now()
    payload = {col: json.dumps(incident[col], ensure_ascii=False) for col in _INCIDENT_JSON_COLUMNS}
    with _connect() as conn:
        # Le verrou d'écriture est pris d'emblée : deux threads qui corrèlent le même utilisateur
        # se sérialisent au lieu de créer deux lignes (l'index UNIQUE est le filet de sécurité).
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT incident_id, event_ids, severity FROM incidents WHERE cluster_key = ?",
                           (incident["cluster_key"],)).fetchone()
        if row is None:
            conn.execute(
                """INSERT INTO incidents (timestamp, incident_id, type, severity, mitre_id, user, ip, narrative,
                                          source, scenario, mitre_name, evidence, recommendations, chain,
                                          event_ids, cluster_key, first_seen, last_seen, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'gateway', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (now, incident["incident_id"], incident["type"], incident["severity"], incident["mitre_id"],
                 incident["user"], incident.get("ip", "n/a"), incident["narrative"], incident["scenario"],
                 incident["mitre_name"], payload["evidence"], payload["recommendations"], payload["chain"],
                 payload["event_ids"], incident["cluster_key"], incident["first_seen"], incident["last_seen"], now))
            return {"incident_id": incident["incident_id"], "created": True, "changed": True}

        if row["event_ids"] == payload["event_ids"] and row["severity"] == incident["severity"]:
            return {"incident_id": row["incident_id"], "created": False, "changed": False}
        conn.execute(
            """UPDATE incidents SET type=?, severity=?, mitre_id=?, mitre_name=?, scenario=?, narrative=?,
                                    evidence=?, recommendations=?, chain=?, event_ids=?, last_seen=?, updated_at=?
               WHERE cluster_key = ?""",
            (incident["type"], incident["severity"], incident["mitre_id"], incident["mitre_name"],
             incident["scenario"], incident["narrative"], payload["evidence"], payload["recommendations"],
             payload["chain"], payload["event_ids"], incident["last_seen"], now, incident["cluster_key"]))
        return {"incident_id": row["incident_id"], "created": False, "changed": True}


def update_incident_narrative(incident_id: str, narrative: str) -> None:
    with _connect() as conn:
        conn.execute("UPDATE incidents SET narrative = ? WHERE incident_id = ?", (narrative, incident_id))
