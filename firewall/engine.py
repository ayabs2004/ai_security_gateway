"""
Moteur de décision de l'Agent Firewall : déterministe, aucun LLM.

evaluate() collecte des SIGNAUX (RBAC, destination, secrets, DLP, injection,
sensibilité de l'outil, vélocité, séquence, anomalie ML) puis délègue la décision
au Risk Engine (firewall/risk_engine.py).
"""

from datetime import datetime, timezone

from config import get_timezone
from firewall.models import ToolRequest, FirewallResponse, Decision, RiskLevel, SignalDetail
from firewall.policies import POLICIES, DEFAULT_POLICY, ROLE_HIERARCHY
from firewall.anomaly import get_anomaly_score
from firewall.destinations import has_external_recipient
from firewall.velocity import check_velocity, check_sequence
from firewall.risk_engine import (
    Signal, WEIGHTS, SENSITIVITY_POINTS, anomaly_points, combine,
    score_to_level, max_level,
)
from security.secret_scanner import scan_arguments
from security.prompt_injection import scan_arguments_for_injection, BLOCK_THRESHOLD as INJ_BLOCK

RISK_BY_NAME = {"LOW": RiskLevel.LOW, "MEDIUM": RiskLevel.MEDIUM,
                "HIGH": RiskLevel.HIGH, "CRITICAL": RiskLevel.CRITICAL}


def _text_to_scan(arguments: dict, keys: list[str]) -> str:
    return "\n".join(str(arguments[k]) for k in keys if k in arguments and arguments[k])


def _pii_signal(policy: dict, request: ToolRequest, external: bool) -> Signal | None:
    """Passe le contenu SORTANT (ex: corps d'email) au DLP/Presidio."""
    keys = policy.get("scan_pii_args")
    if not keys:
        return None
    text = _text_to_scan(request.arguments, keys)
    if not text:
        return None

    from dlp.detector import detect_pii, pii_available
    from dlp.policy import decide_action
    from dlp.models import DlpAction

    if not pii_available():
        return None  # dégradation assumée : pas de scan PII, les autres signaux restent actifs

    entities = detect_pii(text)
    action, _, dlp_reason = decide_action(entities)
    if action == DlpAction.BLOCK:
        return Signal("dlp_block", 100, f"DLP : {dlp_reason}", hard_block=True)
    if action == DlpAction.SANITIZE:
        key = "pii_in_content_external" if external else "pii_in_content_internal"
        where = "vers l'extérieur" if external else "en interne"
        return Signal(key, WEIGHTS[key], f"Données personnelles détectées dans le contenu envoyé {where} ({dlp_reason})")
    return None


def evaluate(request: ToolRequest, now: datetime | None = None, static_only: bool = False) -> FirewallResponse:
    """
    now    : horloge du SERVEUR (injectable pour les tests/simulations ; jamais fournie par le client).
    static_only : True pour une RE-VALIDATION après confirmation humaine : on ne re-teste que les
                  règles statiques (rôle, destination, secrets, contenu). Le comportement
                  (anomalie ML, vélocité, séquence) est exactement ce que l'humain vient de
                  valider ; le ré-évaluer rendrait CONFIRM inutilisable (blocage après "oui").
                  Ne touche pas non plus aux compteurs.
    """
    now = now or datetime.now(timezone.utc)
    policy = POLICIES.get(request.tool_name, DEFAULT_POLICY)
    signals: list[Signal] = []

    # --- 1. RBAC ---------------------------------------------------------
    required = ROLE_HIERARCHY.get(policy["min_role"], 3)
    if ROLE_HIERARCHY.get(request.user_role, 0) < required:
        signals.append(Signal(
            "insufficient_role", 100,
            f"L'utilisateur a le rôle '{request.user_role}', mais l'outil "
            f"'{request.tool_name}' requiert au minimum '{policy['min_role']}'.",
            hard_block=True))

    # --- 2. Destination (arguments ET champ destination, tous deux évalués) ---
    candidates = [request.destination]
    if policy.get("destination_arg"):
        candidates.append(request.arguments.get(policy["destination_arg"]))
    external = any(has_external_recipient(str(c)) for c in candidates if c)
    if external:
        shown = next(str(c) for c in candidates if c and has_external_recipient(str(c)))
        if policy["external_export_blocked"]:
            signals.append(Signal(
                "external_export_blocked", 100,
                f"L'outil '{request.tool_name}' ne peut pas envoyer de données vers une "
                f"destination externe non autorisée : {shown}.", hard_block=True))
        else:
            signals.append(Signal(
                "external_destination", WEIGHTS["external_destination"],
                f"Destinataire externe : {shown}."))

    # --- 3. Secrets dans les arguments ---------------------------------
    secrets = scan_arguments(request.arguments)
    if secrets:
        kinds = ", ".join(sorted({s.type for s in secrets}))
        signals.append(Signal(
            "secret_detected", 100,
            f"Secret détecté dans les arguments ({kinds}) : jamais transmis à un outil.",
            hard_block=True))

    # --- 4. DLP / PII sur le contenu sortant ---------------------------
    pii = _pii_signal(policy, request, external)
    if pii:
        signals.append(pii)

    # --- 5. Prompt injection dans les arguments -------------------------
    injection = scan_arguments_for_injection(request.arguments)
    if injection.score >= INJ_BLOCK:
        signals.append(Signal(
            "prompt_injection_detected", 100,
            f"Instruction de type injection dans les arguments ({', '.join(injection.matched_rules)}).",
            hard_block=True))
    elif injection.verdict == "SUSPICIOUS":
        signals.append(Signal(
            "prompt_injection_suspicious", WEIGHTS["prompt_injection_suspicious"],
            f"Formulation suspecte dans les arguments ({', '.join(injection.matched_rules)})."))

    # --- 6. Sensibilité intrinsèque + planchers de policy ---------------
    signals.append(Signal(
        "tool_sensitivity", SENSITIVITY_POINTS[policy["risk"]],
        f"Outil '{request.tool_name}' de sensibilité {policy['risk']}."))
    if policy["destructive"]:
        signals.append(Signal(
            "destructive_operation_requires_confirmation", 0,
            f"L'outil '{request.tool_name}' effectue une opération destructive.",
            floor=Decision.CONFIRM))
    elif policy["requires_confirmation"]:
        signals.append(Signal(
            "policy_requires_confirmation", 0,
            f"L'outil '{request.tool_name}' requiert une confirmation par policy.",
            floor=Decision.CONFIRM))

    # --- 7. Comportement : ML, vélocité, séquence -----------------------
    hour = now.astimezone(get_timezone()).hour
    anomaly_score = None if static_only else get_anomaly_score(request.user_id, request.tool_name, hour, external)
    if static_only:
        pass
    elif anomaly_score is None:
        signals.append(Signal("cold_start", WEIGHTS["cold_start"],
                              f"Aucun profil comportemental pour '{request.user_id}' (historique insuffisant)."))
    else:
        pts = anomaly_points(anomaly_score)
        if pts:
            signals.append(Signal(
                "behavioral_anomaly", pts,
                f"Comportement inhabituel pour '{request.user_id}' (score d'anomalie {anomaly_score}) : "
                "cet outil ou cet horaire ne correspond pas à ses habitudes."))

    if not static_only:
        velocity = check_velocity(request.user_id, now)
        sequence = check_sequence(request.user_id, request.tool_name, now)
        if sequence["matched"]:
            signals.append(Signal(
                "suspicious_sequence", WEIGHTS["suspicious_sequence"],
                f"Séquence d'actions suspecte pour '{request.user_id}' : {sequence['explanation']}"))
        if velocity["is_burst"]:
            signals.append(Signal(
                "velocity_burst", WEIGHTS["velocity_burst"],
                f"{velocity['count_in_window']} appels de '{request.user_id}' en moins de 60 s : rythme inhabituellement élevé."))

    # --- Décision --------------------------------------------------------
    score, decision, monitored = combine(signals)
    active = [s for s in signals if s.points > 0 or s.hard_block or s.floor]
    ranked = sorted(active, key=lambda s: (s.hard_block, s.points), reverse=True)

    level = score_to_level(score)
    if decision != Decision.ALLOW:
        level = max_level(level, RISK_BY_NAME[policy["risk"]])

    if decision == Decision.ALLOW and not monitored:
        reason = "Action autorisée : rôle suffisant, pas de risque notable, comportement habituel."
        rule = None
    else:
        # sensibilité seule n'explique pas une décision : on la cite en dernier
        explaining = [s for s in ranked if s.name != "tool_sensitivity"] or ranked
        reason = " ".join(s.detail for s in explaining)
        rule = explaining[0].name if explaining else None

    prompt = None
    if decision == Decision.CONFIRM:
        shown_args = str(request.arguments)
        if len(shown_args) > 200:
            shown_args = shown_args[:200] + "…"
        prompt = f"Confirmez-vous l'exécution de '{request.tool_name}' avec les arguments {shown_args} ? Motif : {reason}"

    return FirewallResponse(
        decision=decision, risk_level=level, reason=reason, rule_triggered=rule,
        confirmation_prompt=prompt, anomaly_score=anomaly_score,
        risk_score=score, monitored=monitored,
        signals=[SignalDetail(signal=s.name, points=s.points, detail=s.detail) for s in ranked],
    )
