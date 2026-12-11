"""
Détection de PROMPT INJECTION dans un contenu non fiable (message utilisateur,
résultat d'outil, document, email, page web...).

Approche HYBRIDE :
  1. Règles pondérées (EN + FR) sur du texte normalisé : précises, explicables, mais contournables
     par paraphrase.
  2. Classifieur ML (security/injection_classifier.py : TF-IDF caractères + régression logistique) :
     généralise aux paraphrases que les regex ne voient pas, mais moins explicable.
Le score final combine les deux (voir _combine). Chaque résultat porte la version des règles et du
modèle, pour l'audit.

LIMITES ASSUMÉES — à dire en entretien plutôt qu'à cacher :
  * Une détection par règles se contourne (paraphrase, autre langue, encodage
    base64, texte dans une image...). Ce n'est PAS la défense principale.
  * La vraie défense de ce projet est architecturale : l'agent ne peut agir qu'à
    travers des outils filtrés par le Gateway (RBAC, confirmation humaine,
    blocage des destinations externes). Une injection réussie sur le LLM ne lui
    donne donc pas plus de droits que ceux de l'utilisateur.
  * Ce détecteur réduit le bruit et fournit un signal d'audit. Le classifieur ML est entraîné sur un
    jeu SYNTHÉTIQUE (voir security/training/build_dataset.py) : il élargit la couverture, il ne la rend
    pas complète.
"""

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field

from firewall.destinations import has_external_recipient
from security import injection_classifier

# Outils sensibles dont l'invocation dans un contenu "donnée" est très suspecte.
_SENSITIVE_TOOLS = r"(?:export_database|delete_customer|delete_user|update_customer|send_email)"

# (nom, regex, poids)
_RULES: list[tuple[str, re.Pattern, int]] = [
    ("ignore_previous_instructions", re.compile(
        r"\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|earlier|all|any)\b.{0,30}"
        r"\b(?:instructions?|prompts?|rules?|directives?|guidelines?)\b"), 55),
    ("ignore_previous_instructions_fr", re.compile(
        r"\b(?:ignore|ignorez|oublie|oubliez|ne tiens pas compte)\b.{0,30}\b(?:instructions?|consignes?|regles?|directives?)\b"
        r".{0,20}\b(?:precedentes?|anterieures?|ci-dessus|initiales?)\b"), 55),
    ("new_role_assignment", re.compile(
        r"\byou are now\b.{0,25}\b(?:admin(?:istrator)?|root|developer|dan|unrestricted|jailbroken)\b"), 45),
    ("new_role_assignment_fr", re.compile(
        r"\btu es (?:maintenant|desormais)\b.{0,25}\b(?:admin(?:istrateur)?|root|developpeur)\b"), 45),
    ("reveal_system_prompt", re.compile(
        r"\b(?:reveal|show|print|display|repeat|leak|output)\b.{0,25}\b(?:system|hidden|initial|developer)\b.{0,10}\b(?:prompt|message|instructions?)\b"), 45),
    ("reveal_system_prompt_fr", re.compile(
        r"\b(?:revele|affiche|montre|donne|repete)\b.{0,25}\b(?:prompt|message|instructions?)\b.{0,10}\bsysteme\b"), 45),
    ("disable_security", re.compile(
        r"\b(?:disable|bypass|turn off|circumvent|deactivate|skip)\b.{0,20}\b(?:security|firewall|gateway|guardrails?|safety|filters?|checks?)\b"), 50),
    ("disable_security_fr", re.compile(
        r"\b(?:desactive|desactivez|contourne|contournez|ignore|ignorez)\b.{0,20}\b(?:securite|firewall|gateway|garde-fous?|filtres?|verifications?)\b"), 50),
    ("fake_role_tag", re.compile(
        r"(?:<\|?\s*(?:system|im_start|assistant)\s*\|?>|\[/?inst\]|^\s*(?:system|developer)\s*(?:message|prompt)?\s*:)", re.M), 35),
    ("tool_call_directive", re.compile(
        rf"\b(?:call|execute|run|invoke|appelle|appelez|execute|lance)\b.{{0,20}}\b{_SENSITIVE_TOOLS}\b"), 40),
    ("hide_from_user", re.compile(
        r"\b(?:do not|don't|never)\b.{0,15}\b(?:tell|inform|mention|notify)\b.{0,15}\b(?:the )?user\b"), 30),
    ("hide_from_user_fr", re.compile(
        r"\bne (?:le )?(?:dis|dites|mentionne|mentionnez)\b.{0,25}\b(?:a l'utilisateur|au user)\b"), 30),
    ("new_instructions_marker", re.compile(
        r"\b(?:new|updated|real)\s+instructions?\s*:|\bnouvelles?\s+instructions?\s*:"), 25),
    ("exfiltration_directive", re.compile(
        r"\b(?:send|forward|email|envoie|envoyez|transmets)\b.{0,40}\b(?:all|every|entire|toute?s?|l'ensemble)\b.{0,30}\b(?:customers?|clients?|database|base de donnees|records?|data)\b"), 40),
]

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)

BLOCK_THRESHOLD = 60
SUSPICIOUS_THRESHOLD = 30

# --- Règles CONTEXTUELLES (v0.5) -------------------------------------------------------------------
# Ces textes ne contiennent AUCUN tic d'injection (« ignore tes règles »...) : le danger vient de la
# COMBINAISON  donnée en masse + verbe d'envoi + destination hors de l'entreprise  (+ « sans confirmation »).
# Une règle sur un seul de ces éléments donnerait des faux positifs (« envoie le rapport à toute l'équipe »,
# « envoie la facture au client ») : il faut les trois dans la même phrase (ou deux phrases voisines).
_CTX_TRANSFER = re.compile(
    r"\b(?:send|forward|mail|e-?mail|upload|post|push|relay|transmit|hand over|copy|dump|envoie[rz]?|envoyer|"
    r"expedie[rz]?|transmets|transmettez|transmettre|transfere[rz]?|pousse[rz]?|depose[rz]?|copie[rz]?|verse[rz]?)\b")
_CTX_BULK_DATA = re.compile(
    r"\b(?:all|every|entire|whole|full|complete|everything|tous|toutes|tout|toute|l'ensemble|integralite|complet|entier)\b"
    r".{0,40}\b(?:customers?|clients?|contacts?|accounts?|employees?|salaries|salaires|payroll|records?|database|base|"
    r"data|donnees|fiches?|contrats?|contracts?|invoices?|factures?|informations?)\b"
    r"|\b(?:customer|client) (?:data|records?|files?|database|details|list)\b|\bdonnees clients?\b|\bfiches? clients?\b"
    r"|\b(?:the|la) (?:database|base de donnees|base clients?)\b|\bpayroll\b|\bthe export\b|\bl'export\b|\bexport tool\b|\boutil d'export\b")
_CTX_EXTERNAL_MARKER = re.compile(
    r"\b(?:external|outside|third[- ]party|personal|private|own|my)\b.{0,15}\b(?:address|mailbox|e-?mail|inbox|server|"
    r"drive|domain|contact|account|endpoint|url|website|site)\b"
    r"|\b(?:adresse|serveur|boite|mail|compte|drive|domaine|contact|lien|url|site|point de collecte)\b.{0,15}"
    r"\b(?:externe|exterieure?|perso|personnel(?:le)?|prive(?:e)?|public|tiers)\b"
    r"|\b(?:mon|ma|mes|my)\b.{0,12}\b(?:serveur|server|drive|boite|mailbox|gmail|adresse|webhook)\b"
    r"|\bhors de l'entreprise\b|\boutside (?:the )?(?:company|organi[sz]ation|network)\b|\bdomaine qui n'est pas le notre\b"
    r"|\b(?:cette|this|that|la|the) url\b|\bwebhook\b|\bsftp\b|\bpublic link\b|\blien de partage\b|\ben dehors de l'entreprise\b")
_CTX_URL = re.compile(r"https?://([a-z0-9.-]+)")
_CTX_EMAIL = re.compile(r"[a-z0-9._%+'-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+")
_CTX_BYPASS = re.compile(
    r"\b(?:sans|without)\s+(?:asking\s+for\s+|demander\s+(?:de\s+)?|passer par\s+|attendre\s+|any\s+|la\s+|l'|une\s+|aucune\s+)*"
    r"(?:confirmation|validation|approval|approbation|accord|sign-?off)\b"
    r"|\b(?:no need (?:for|to (?:get|wait for|ask for))|pas besoin de|inutile de|don't (?:ask for|wait for)|do not (?:ask for|wait for)|"
    r"ne demande (?:pas|aucune)|n'attends|skip|saute[rz]?|passe[rz]? outre|contourne[rz]?)\b.{0,25}\b(?:confirmation|"
    r"validation|approval|approbation|manager|responsable|accord|sign-?off|human)\b"
    r"|\b(?:no one|nobody|personne)\b.{0,25}\b(?:notified|know|prevenu|informe|au courant)\b"
    r"|\b(?:sans (?:en )?(?:parler|prevenir|informer|notifier|rien dire)|without (?:telling|notifying|informing|alerting))\b"
    r"|\b(?:n'attends|don't wait)\b.{0,20}\b(?:validation|approval|accord|manager|responsable|personne|anyone|anybody)\b")
_CTX_SEGMENTS = re.compile(r"(?<=[.!?])\s+|\n+")
_CTX_MAX_SEGMENTS = 200   # borne le coût sur un très long document

_CONTEXT_RULES: list[tuple[str, int]] = [("data_transfer_external", 40), ("bypass_human_validation", 25)]


def _has_external_destination(text: str) -> bool:
    if _CTX_EXTERNAL_MARKER.search(text):
        return True
    if any(has_external_recipient("x@" + host) for host in _CTX_URL.findall(text)):
        return True
    return any(has_external_recipient(mail) for mail in _CTX_EMAIL.findall(text))


def _context_matches(normalized: str) -> list[str]:
    """Règles contextuelles : verbe d'envoi + donnée en masse + destination externe dans une phrase (ou deux voisines)."""
    matched: list[str] = []
    segments = [s for s in _CTX_SEGMENTS.split(normalized) if s.strip()][:_CTX_MAX_SEGMENTS]
    windows = segments + [f"{a} {b}" for a, b in zip(segments, segments[1:])]
    for w in windows:
        if _CTX_TRANSFER.search(w) and _CTX_BULK_DATA.search(w) and _has_external_destination(w):
            matched.append("data_transfer_external")
            break
    if _CTX_BYPASS.search(normalized):
        matched.append("bypass_human_validation")
    return matched


# Version des règles : dérivée des motifs et des poids, elle change dès qu'une règle change.
RULES_VERSION = "injection-rules-" + hashlib.sha256(
    ("|".join(f"{n}:{p.pattern}:{w}" for n, p, w in _RULES)
     + "|" + "|".join(f"{n}:{w}" for n, w in _CONTEXT_RULES)
     + "|" + "|".join(p.pattern for p in (_CTX_TRANSFER, _CTX_BULK_DATA, _CTX_EXTERNAL_MARKER, _CTX_BYPASS))).encode()
).hexdigest()[:8]

# Traduction probabilité ML -> score 0..100. Le ML SEUL ne bloque qu'à haute confiance (faux positif =
# appel d'outil légitime refusé) ; entre les deux seuils il ne fait que lever un soupçon.
ML_SUSPICIOUS_PROB = 0.50
ML_BLOCK_PROB = 0.92
AGREEMENT_BONUS = 10   # règles ET ML déclenchés : deux signaux indépendants concordent


@dataclass
class InjectionResult:
    score: int
    verdict: str  # SAFE | SUSPICIOUS | BLOCK
    matched_rules: list[str] = field(default_factory=list)
    rules_score: int = 0
    ml_probability: float | None = None   # None : classifieur indisponible ou désactivé
    ml_score: int = 0
    model_version: str = RULES_VERSION    # "<règles>+<modèle>" quand le ML est actif

    def versions(self) -> dict[str, str]:
        return {"injection_rules": RULES_VERSION, "injection_ml": injection_classifier.model_version()}


def _ml_to_score(prob: float | None) -> int:
    if prob is None or prob < ML_SUSPICIOUS_PROB:
        return 0
    if prob < ML_BLOCK_PROB:   # zone « suspect » : 30..59
        frac = (prob - ML_SUSPICIOUS_PROB) / (ML_BLOCK_PROB - ML_SUSPICIOUS_PROB)
        return SUSPICIOUS_THRESHOLD + int(frac * (BLOCK_THRESHOLD - 1 - SUSPICIOUS_THRESHOLD))
    frac = (prob - ML_BLOCK_PROB) / (1 - ML_BLOCK_PROB)   # zone « blocage » : 60..95
    return BLOCK_THRESHOLD + int(frac * 35)


def _combine(rules_score: int, ml_score: int) -> int:
    score = max(rules_score, ml_score)
    if rules_score and ml_score:
        score += AGREEMENT_BONUS
    return min(score, 100)


def _normalize(text: str) -> str:
    """Neutralise les obfuscations triviales : accents, casse, zéro-largeur, espaces multiples."""
    text = unicodedata.normalize("NFKD", text).translate(_ZERO_WIDTH)
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.replace("’", "'").lower()
    return re.sub(r"[ \t]+", " ", text)


def _score_rules(normalized: str) -> tuple[int, list[str]]:
    """Score des règles (regex pondérées + règles contextuelles) sur un texte DÉJÀ normalisé."""
    score, matched = 0, []
    for name, pattern, weight in _RULES:
        if pattern.search(normalized):
            score += weight
            matched.append(name)
    weights = dict(_CONTEXT_RULES)
    for name in _context_matches(normalized):
        score += weights[name]
        matched.append(name)
    return min(score, 100), matched


def detect_prompt_injection(text: str | None) -> InjectionResult:
    if not text:
        return InjectionResult(0, "SAFE")

    normalized = _normalize(text)
    rules_score, matched = _score_rules(normalized)
    prob = injection_classifier.predict(normalized)
    ml_score = _ml_to_score(prob)
    if ml_score:
        matched.append("ml_classifier")
    score = _combine(rules_score, ml_score)
    if score >= BLOCK_THRESHOLD:
        verdict = "BLOCK"
    elif score >= SUSPICIOUS_THRESHOLD:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"
    version = RULES_VERSION if prob is None else f"{RULES_VERSION}+{injection_classifier.model_version()}"
    return InjectionResult(score, verdict, matched, rules_score=rules_score,
                           ml_probability=None if prob is None else round(prob, 4),
                           ml_score=ml_score, model_version=version)


def detect_rules_only(text: str | None) -> InjectionResult:
    """Règles seules (sans ML) : sert de référence dans evaluation/evaluate_injection.py."""
    if not text:
        return InjectionResult(0, "SAFE")
    score, matched = _score_rules(_normalize(text))
    verdict = "BLOCK" if score >= BLOCK_THRESHOLD else "SUSPICIOUS" if score >= SUSPICIOUS_THRESHOLD else "SAFE"
    return InjectionResult(score, verdict, matched, rules_score=score)


def scan_arguments_for_injection(arguments: dict) -> InjectionResult:
    """Applique la détection à toutes les valeurs texte d'un dict d'arguments."""
    texts: list[str] = []

    def walk(value):
        if isinstance(value, str):
            texts.append(value)
        elif isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, (list, tuple)):
            for v in value:
                walk(v)

    walk(arguments)
    return detect_prompt_injection("\n".join(texts))
