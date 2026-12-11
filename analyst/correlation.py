"""
Incident Correlation Engine : transforme les événements du Gateway en INCIDENTS multi-étapes.

Avant, chaque décision (BLOCK, CONFIRM...) restait une ligne isolée dans `events`, et l'analyste
(`/analyze-logs`) ne voyait que des logs d'authentification passés à la main. Ici :

    événements  ->  ÉTAPES  ->  CHAÎNES (par utilisateur, fenêtre de temps)  ->  INCIDENTS

  1. ÉTAPE : un événement qui porte un signal d'attaque est rattaché à une étape de la chaîne
     (injection, reconnaissance, abus de privilèges, exposition d'identifiants, action destructrice,
     exfiltration) et à une technique MITRE. Table déterministe : ce sont des faits du Gateway,
     pas des hypothèses d'un LLM.
  2. CHAÎNE : les étapes d'un même utilisateur séparées de moins de WINDOW_MINUTES forment une chaîne.
  3. SCÉNARIO : la suite d'étapes est comparée à des playbooks ordonnés (ex. reconnaissance PUIS
     exfiltration). Un événement banal n'est jamais un incident ; une chaîne l'est si une étape est
     grave (>= HIGH) ou si elle enchaîne au moins deux étapes distinctes.

Idempotence : un incident est identifié par (utilisateur, 1re étape). Rejouer la corrélation avec les
mêmes événements ne change rien ; un événement de plus MET À JOUR l'incident existant.

Le LLM (narrator.py) n'intervient qu'à la fin, en tâche de fond, et ne reçoit QUE des faits contrôlés
(nom d'étape, outil, décision) : jamais un argument, un destinataire ou une raison, qui peuvent contenir
du texte choisi par l'attaquant.

Limite assumée : la corrélation se fait sur les événements du Gateway. Les incidents issus de logs
d'authentification (`/analyze-logs`) ne sont pas encore rapprochés de ces chaînes (leurs incidents ne
conservent pas l'horodatage de l'événement d'origine).
"""

import hashlib
import json
import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import config
from analyst import narrator
from db import storage
from firewall.policies import POLICIES

logger = logging.getLogger("gateway.correlation")

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _sev_rank(sev: str) -> int:
    return SEVERITY_ORDER.index(sev)


# ---------------------------------------------------------------------------
# Étapes de la chaîne d'attaque (ordre = avancement typique d'une attaque)
# ---------------------------------------------------------------------------

STAGES: dict[str, dict] = {
    "initial_access": {"rank": 1, "label": "Détournement de l'agent (injection)",
                       "mitre_id": "AML.T0051", "mitre_name": "LLM Prompt Injection"},   # MITRE ATLAS
    "collection": {"rank": 2, "label": "Reconnaissance / collecte de données",
                   "mitre_id": "T1213", "mitre_name": "Data from Information Repositories"},
    "privilege_abuse": {"rank": 3, "label": "Abus de privilèges",
                        "mitre_id": "T1548", "mitre_name": "Abuse Elevation Control Mechanism"},
    "credential_exposure": {"rank": 4, "label": "Exposition d'identifiants",
                            "mitre_id": "T1552", "mitre_name": "Unsecured Credentials"},
    "impact": {"rank": 5, "label": "Action destructrice",
               "mitre_id": "T1485", "mitre_name": "Data Destruction"},
    "exfiltration": {"rank": 6, "label": "Exfiltration de données",
                     "mitre_id": "T1567", "mitre_name": "Exfiltration Over Web Service"},
}

# signal (ou règle) du Gateway -> (étape, gravité si l'action a été arrêtée)
SIGNAL_STAGE: dict[str, tuple[str, str]] = {
    "prompt_injection_detected": ("initial_access", "HIGH"),
    "prompt_injection_user_input": ("initial_access", "HIGH"),
    "indirect_prompt_injection": ("initial_access", "HIGH"),
    "prompt_injection_suspicious": ("initial_access", "MEDIUM"),
    "suspicious_sequence": ("collection", "MEDIUM"),
    "velocity_burst": ("collection", "MEDIUM"),
    "insufficient_role": ("privilege_abuse", "HIGH"),
    "secret_detected": ("credential_exposure", "HIGH"),
    "external_export_blocked": ("exfiltration", "CRITICAL"),
    "dlp_block": ("exfiltration", "CRITICAL"),
    "external_destination": ("exfiltration", "HIGH"),
    "pii_in_content_external": ("exfiltration", "HIGH"),
}

# Une action seulement AUTORISÉE ne peut pas peser autant qu'une action arrêtée : sans ce plafond,
# chaque e-mail externe « surveillé » deviendrait un incident.
DECISION_SEVERITY_CAP = {"ALLOW": "MEDIUM", "CONFIRM": "HIGH", "CANCELLED": "MEDIUM", "CONFIRMED": "HIGH"}
NOTABLE_DECISIONS = {"BLOCK", "CONFIRM", "QUARANTINED", "CONFIRMED", "CANCELLED"}


@dataclass
class Step:
    event_id: int
    timestamp: str
    tool: str
    decision: str
    risk_score: int | None
    stage: str                       # étape principale (la plus avancée)
    also: list[str]                  # autres étapes portées par le même événement
    severity: str
    signals: list[str]
    detail: str                      # raison du Gateway : AFFICHAGE uniquement (jamais envoyée au LLM)

    def stages(self) -> list[str]:
        return [self.stage, *self.also]

    def to_dict(self) -> dict:
        info = STAGES[self.stage]
        return {
            "event_id": self.event_id, "timestamp": self.timestamp, "tool": self.tool,
            "decision": self.decision, "risk_score": self.risk_score,
            "stage": self.stage, "stage_label": info["label"], "also": self.also,
            "mitre_id": info["mitre_id"], "mitre_name": info["mitre_name"],
            "severity": self.severity, "signals": self.signals, "detail": self.detail,
        }


# ---------------------------------------------------------------------------
# 1. Événement -> étape
# ---------------------------------------------------------------------------

def _signal_names(event: dict) -> list[str]:
    names: list[str] = []
    raw = event.get("signals")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = []
    for s in raw or []:
        if isinstance(s, dict) and s.get("signal"):
            names.append(s["signal"])
    # Les événements sans détail de signaux (message utilisateur bloqué, quarantaine, résolutions
    # de confirmation) ne portent que la règle déclenchée.
    if event.get("rule_triggered") and event["rule_triggered"] not in names:
        names.append(event["rule_triggered"])
    return names


def _shorten(text: str, limit: int = 600) -> str:
    """Coupe à la limite sur une frontière de mot, avec une ellipse (une coupe en plein mot ressemble à un bug)."""
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(" ,;:.") + "…"


def event_to_step(event: dict) -> Step | None:
    """Retourne l'étape correspondant à un événement, ou None si l'événement est banal."""
    decision = event.get("decision") or ""
    monitored = bool(event.get("monitored"))
    if decision not in NOTABLE_DECISIONS and not monitored:
        return None

    names = _signal_names(event)
    found: dict[str, str] = {}                      # étape -> gravité
    for name in names:
        if name in SIGNAL_STAGE:
            stage, sev = SIGNAL_STAGE[name]
            if stage not in found or _sev_rank(sev) > _sev_rank(found[stage]):
                found[stage] = sev

    # Outil destructeur réellement exécuté (après confirmation) ou tenté puis refusé.
    policy = POLICIES.get(event.get("tool_name") or "")
    if policy and policy.get("destructive") and decision in ("CONFIRMED", "BLOCK"):
        found.setdefault("impact", "HIGH" if decision == "BLOCK" else "MEDIUM")

    if not found:
        return None

    cap = DECISION_SEVERITY_CAP.get(decision)
    if cap:
        found = {st: (sev if _sev_rank(sev) <= _sev_rank(cap) else cap) for st, sev in found.items()}

    ordered = sorted(found, key=lambda st: STAGES[st]["rank"], reverse=True)
    return Step(
        event_id=event["id"], timestamp=event["timestamp"], tool=event.get("tool_name") or "?",
        decision=decision, risk_score=event.get("risk_score"),
        stage=ordered[0], also=ordered[1:],
        severity=max(found.values(), key=_sev_rank), signals=names,
        detail=_shorten(event.get("reason") or ""),
    )


def build_steps(events: list[dict]) -> list[Step]:
    steps = [s for s in (event_to_step(e) for e in events) if s]
    return sorted(steps, key=lambda s: (_ts(s.timestamp) or datetime.min.replace(tzinfo=timezone.utc), s.event_id))


def _ts(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(value)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# 2. Étapes -> chaînes (fenêtre de temps)
# ---------------------------------------------------------------------------

def cluster_steps(steps: list[Step], window_minutes: float | None = None) -> list[list[Step]]:
    """Coupe la liste (déjà triée) dès que deux étapes consécutives sont séparées de plus de la fenêtre."""
    gap = timedelta(minutes=config.INCIDENT_WINDOW_MINUTES if window_minutes is None else window_minutes)
    clusters: list[list[Step]] = []
    previous: datetime | None = None
    for step in steps:
        current = _ts(step.timestamp)
        if clusters and (previous is None or current is None or current - previous <= gap):
            clusters[-1].append(step)
        else:
            clusters.append([step])
        previous = current or previous
    return clusters


# ---------------------------------------------------------------------------
# 3. Chaîne -> scénario (playbooks, du plus spécifique au plus général)
# ---------------------------------------------------------------------------

def _first_index(chain: list[Step], stages: set[str]) -> int | None:
    for i, step in enumerate(chain):
        if stages & set(step.stages()):
            return i
    return None


def _last_index(chain: list[Step], stages: set[str]) -> int | None:
    for i in range(len(chain) - 1, -1, -1):
        if stages & set(chain[i].stages()):
            return i
    return None


def _happens_before(chain: list[Step], first: set[str], later: set[str]) -> bool:
    """Une étape de `first` arrive au plus tard en même temps qu'une étape de `later`."""
    a, b = _first_index(chain, first), _last_index(chain, later)
    return a is not None and b is not None and a <= b   # <= : un même appel peut porter les deux étapes


def _distinct_tools(chain: list[Step], stage: str) -> int:
    return len({s.tool for s in chain if stage in s.stages()})


@dataclass(frozen=True)
class Playbook:
    key: str
    type_label: str
    min_severity: str
    recommendations: tuple[str, ...]
    headline_stage: str


PLAYBOOKS: list[tuple[Playbook, "callable"]] = [
    (Playbook("agent_hijack_exfiltration", "Agent Hijack followed by Data Exfiltration", "CRITICAL",
              ("Traiter la session de l'agent comme compromise et la réinitialiser",
               "Retrouver la source du contenu piégé (note client, e-mail, document) et la nettoyer",
               "Vérifier qu'aucune donnée n'est sortie : les tentatives ci-dessous ont été arrêtées par le Gateway",
               "Auditer les autres actions de l'utilisateur sur la période"), "exfiltration"),
     lambda c: _happens_before(c, {"initial_access"}, {"exfiltration", "credential_exposure"})),

    (Playbook("recon_to_exfiltration", "Reconnaissance followed by Data Exfiltration", "CRITICAL",
              ("Contacter l'utilisateur : le compte est peut-être compromis",
               "Auditer l'historique complet de consultation de cet utilisateur",
               "Restreindre temporairement ses droits d'export",
               "Alerter le responsable sécurité"), "exfiltration"),
     lambda c: _happens_before(c, {"collection"}, {"exfiltration"})),

    (Playbook("privilege_escalation_attempt", "Privilege Escalation Attempt", "HIGH",
              ("Vérifier auprès de l'utilisateur s'il a tenté ces actions volontairement",
               "Revoir le rôle attribué et les outils exposés à son agent",
               "Surveiller ses prochaines actions"), "privilege_abuse"),
     lambda c: _distinct_tools(c, "privilege_abuse") >= 2),

    (Playbook("credential_leak_attempt", "Credential Leak Attempt", "HIGH",
              ("Révoquer et renouveler le secret concerné (il a été saisi dans une conversation)",
               "Rappeler à l'utilisateur de ne jamais coller de secrets dans un agent"),
     "credential_exposure"),
     lambda c: _first_index(c, {"credential_exposure"}) is not None),
]

GENERIC_MULTI = Playbook("multi_stage_activity", "Multi-Stage Suspicious Activity", "HIGH",
                         ("Examiner la chronologie ci-dessous avec l'utilisateur",
                          "Auditer ses actions autour de cette période"), "collection")

SINGLE_TYPE_LABELS = {
    "initial_access": "Prompt Injection Attempt",
    "collection": "Suspicious Data Collection Pattern",
    "privilege_abuse": "Privilege Abuse Attempt",
    "credential_exposure": "Credential Leak Attempt",
    "impact": "Destructive Action Attempt",
    "exfiltration": "Data Exfiltration Attempt",
}
SINGLE_RECOMMENDATIONS = {
    "initial_access": ("Identifier l'origine du contenu piégé", "Surveiller les actions suivantes de l'utilisateur"),
    "collection": ("Vérifier que cette consultation est justifiée par le travail de l'utilisateur",),
    "privilege_abuse": ("Vérifier si la demande était volontaire", "Revoir les droits de l'utilisateur"),
    "credential_exposure": ("Révoquer et renouveler le secret concerné",),
    "impact": ("Confirmer l'intention avec l'utilisateur",),
    "exfiltration": ("Vérifier la légitimité du destinataire", "Auditer l'historique de l'utilisateur"),
}


def classify(chain: list[Step]) -> Playbook:
    for playbook, matches in PLAYBOOKS:
        if matches(chain):
            return playbook
    distinct = {st for s in chain for st in s.stages()}
    if len(distinct) >= 2:
        return GENERIC_MULTI
    stage = next(iter(distinct))
    return Playbook(f"single_{stage}", SINGLE_TYPE_LABELS[stage], "MEDIUM",
                    SINGLE_RECOMMENDATIONS[stage], stage)


def chain_severity(chain: list[Step], playbook: Playbook) -> str:
    """Gravité max des étapes, +1 cran si la chaîne traverse 3 étapes distinctes ou plus, plancher du playbook."""
    worst = max((_sev_rank(s.severity) for s in chain), default=0)
    if len({st for s in chain for st in s.stages()}) >= 3:
        worst += 1
    return SEVERITY_ORDER[min(max(worst, _sev_rank(playbook.min_severity)), len(SEVERITY_ORDER) - 1)]


def is_incident(chain: list[Step]) -> bool:
    """Un événement banal n'est pas un incident : il faut une étape grave, ou au moins deux étapes distinctes."""
    distinct = {st for s in chain for st in s.stages()}
    return len(distinct) >= 2 or any(_sev_rank(s.severity) >= _sev_rank("HIGH") for s in chain)


# ---------------------------------------------------------------------------
# 4. Chaîne -> incident (dict prêt à stocker)
# ---------------------------------------------------------------------------

def _safe_evidence(chain: list[Step]) -> list[str]:
    """Faits contrôlés uniquement (étape, outil, décision) : c'est ce que voit le LLM narrateur."""
    return [f"{STAGES[s.stage]['label']} : outil '{s.tool}' -> {s.decision}"
            + (f" (score {s.risk_score})" if s.risk_score is not None else "") for s in chain]


def build_incident(user_id: str, chain: list[Step]) -> dict | None:
    if not chain or not is_incident(chain):
        return None
    playbook = classify(chain)
    present = {st for s in chain for st in s.stages()}
    # En-tête MITRE : l'étape phare du scénario si elle est dans la chaîne, sinon la plus avancée.
    headline_stage = (playbook.headline_stage if playbook.headline_stage in present
                      else max(present, key=lambda st: STAGES[st]["rank"]))
    headline = STAGES[headline_stage]
    cluster_key = f"{user_id}:{chain[0].event_id}"
    incident_id = "INC-" + hashlib.sha1(cluster_key.encode()).hexdigest()[:6].upper()
    evidence = _safe_evidence(chain)
    return {
        "incident_id": incident_id, "cluster_key": cluster_key, "user": user_id, "ip": "n/a",
        "type": playbook.type_label, "scenario": playbook.key,
        "severity": chain_severity(chain, playbook),
        "mitre_id": headline["mitre_id"], "mitre_name": headline["mitre_name"],
        "evidence": evidence, "recommendations": list(playbook.recommendations),
        "chain": [s.to_dict() for s in chain], "event_ids": [s.event_id for s in chain],
        "first_seen": chain[0].timestamp, "last_seen": chain[-1].timestamp,
        # gabarit déterministe immédiat ; le LLM peut le remplacer ensuite, en tâche de fond
        "narrative": _chain_narrative(user_id, playbook.type_label, evidence),
    }


def _chain_narrative(user_id: str, type_label: str, evidence: list[str]) -> str:
    """Gabarit déterministe (utilisé tel quel sans clé LLM, et en attendant la narration LLM)."""
    return (f"Chaîne d'actions suspecte de type '{type_label}' pour l'utilisateur '{user_id}' "
            f"({len(evidence)} étape(s)). " + " ; ".join(f"{i}. {e}" for i, e in enumerate(evidence, 1)) + ".")


# ---------------------------------------------------------------------------
# 5. Accès base : corrélation d'un utilisateur / de tous
# ---------------------------------------------------------------------------

def _spawn(fn) -> None:
    threading.Thread(target=fn, daemon=True, name="incident-narration").start()


def _narrate_in_background(incident: dict) -> None:
    """Narration LLM hors du chemin de la requête : un appel réseau (jusqu'à 10 s) ne doit jamais
    retarder ni faire échouer une décision du Gateway."""
    def work() -> None:
        try:
            text = narrator.generate_narrative(
                type_label=incident["type"], mitre_id=incident["mitre_id"], mitre_name=incident["mitre_name"],
                user=incident["user"], ip=incident["ip"], evidence=incident["evidence"])
            storage.update_incident_narrative(incident["incident_id"], text)
        except Exception:
            logger.exception("échec de la narration LLM de %s", incident["incident_id"])
    _spawn(work)


def _since_iso(now: datetime | None, lookback_hours: float) -> str:
    return ((now or datetime.now(timezone.utc)) - timedelta(hours=lookback_hours)).isoformat()


def correlate_user(user_id: str, now: datetime | None = None,
                   lookback_hours: float | None = None) -> list[dict]:
    """Recalcule les chaînes d'un utilisateur et crée/met à jour ses incidents. Idempotent."""
    since = _since_iso(now, config.INCIDENT_LOOKBACK_HOURS if lookback_hours is None else lookback_hours)
    steps = build_steps(storage.get_user_events(user_id, since))
    results = []
    for chain in cluster_steps(steps):
        incident = build_incident(user_id, chain)
        if incident is None:
            continue
        outcome = storage.upsert_correlated_incident(incident)
        if outcome["changed"] and narrator.ANTHROPIC_API_KEY:
            _narrate_in_background({**incident, "incident_id": outcome["incident_id"]})
        results.append({**outcome, "scenario": incident["scenario"], "severity": incident["severity"],
                        "steps": len(chain)})
    return results


def correlate_all(now: datetime | None = None, lookback_hours: float | None = None) -> list[dict]:
    """Rejoue la corrélation pour tous les utilisateurs récents (rattrapage / démonstration)."""
    hours = config.INCIDENT_LOOKBACK_HOURS if lookback_hours is None else lookback_hours
    out: list[dict] = []
    for user in storage.get_users_with_notable_events(_since_iso(now, hours)):
        out += [{"user": user, **r} for r in correlate_user(user, now, hours)]
    return out
