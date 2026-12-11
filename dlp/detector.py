"""
Détection de PII (Personally Identifiable Information) dans du texte libre.

Utilise Microsoft Presidio (open-source) pour la détection d'entités
(NOMS, EMAILS, ADRESSES...) plutôt que des regex faites maison.

On ajoute un recognizer custom pour les numéros de téléphone français,
car les recognizers par défaut de Presidio sont orientés US.
"""

from functools import lru_cache

# Chargement PARESSEUX : importer ce module ne charge plus spaCy/Presidio (plusieurs
# secondes). Le chargement se fait une seule fois, au démarrage de l'API
# (lifespan -> warm_up()), et non pendant la première requête — cause typique
# des timeouts côté agent.

# Entités qu'on considère comme sensibles pour ce projet.
# (Presidio en détecte beaucoup plus ; on filtre pour rester lisible et pertinent.)
RELEVANT_ENTITIES = [
    "PERSON",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "PHONE_NUMBER_FR",
    "LOCATION",
    "CREDIT_CARD",
    "IBAN_CODE",
]

# Score de confiance minimum pour qu'une détection soit retenue.
# Volontairement bas pour PHONE_NUMBER car les formats français sont
# souvent scorés faiblement par le recognizer par défaut (US-centric).
MIN_CONFIDENCE = {
    "default": 0.5,
    "PHONE_NUMBER": 0.3,
    "PERSON": 0.5,
}


@lru_cache(maxsize=1)
def _get_analyzer():
    import logging
    # Presidio tente de télécharger la Public Suffix List ; hors-ligne il se rabat sur
    # son instantané embarqué (fonctionnel) mais journalise une longue trace : on la coupe.
    logging.getLogger("tldextract").setLevel(logging.CRITICAL)
    from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    config = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "fr", "model_name": "fr_core_news_sm"}],
    }
    provider = NlpEngineProvider(nlp_configuration=config)
    nlp_engine = provider.create_engine()

    analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["fr"])

    # Recognizer custom : numéros de téléphone français
    # (06 12 34 56 78, +33 6 12 34 56 78, 01 23 45 67 89...)
    fr_phone_pattern = Pattern(
        name="fr_phone_pattern",
        regex=r"(?:(?:\+|00)33[\s.-]?|0)\s*[1-9](?:[\s.-]?\d{2}){4}",
        score=0.85,
    )
    fr_phone_recognizer = PatternRecognizer(
        supported_entity="PHONE_NUMBER_FR",
        patterns=[fr_phone_pattern],
        supported_language="fr",
    )
    analyzer.registry.add_recognizer(fr_phone_recognizer)

    # CORRECTION : le recognizer de cartes bancaires de Presidio est déclaré pour l'anglais ;
    # avec supported_languages=["fr"] il n'était PAS chargé, donc aucune carte n'était jamais
    # détectée (alors que dlp/policy.py promet de les bloquer). On l'enregistre pour "fr"
    # (il valide la clé de Luhn, ce qui limite les faux positifs).
    from presidio_analyzer.predefined_recognizers import CreditCardRecognizer
    analyzer.registry.add_recognizer(CreditCardRecognizer(supported_language="fr"))

    return analyzer


@lru_cache(maxsize=1)
def _get_anonymizer():
    from presidio_anonymizer import AnonymizerEngine
    return AnonymizerEngine()


def pii_available() -> bool:
    """False si Presidio ou le modèle spaCy français ne sont pas installés :
    le Gateway continue alors de fonctionner (secrets, RBAC...) sans scan PII."""
    try:
        _get_analyzer()
        return True
    except (Exception, SystemExit):
        # SystemExit : hors-ligne, Presidio appelle spacy.cli.download() qui fait sys.exit(1)
        # quand le modèle est absent ; sans ceci le Gateway plantait au démarrage au lieu de
        # dégrader le scan PII comme promis par le README.
        return False


def warm_up() -> bool:
    """Charge les modèles maintenant (appelé au démarrage)."""
    return pii_available()


def detect_pii(text: str) -> list[dict]:
    """
    Retourne la liste des entités PII détectées dans le texte.
    Chaque entité : {"entity_type": str, "start": int, "end": int, "score": float, "text": str}
    """
    results = _get_analyzer().analyze(text=text, language="fr")

    filtered = []
    for r in results:
        if r.entity_type not in RELEVANT_ENTITIES:
            continue
        min_score = MIN_CONFIDENCE.get(r.entity_type, MIN_CONFIDENCE["default"])
        if r.score < min_score:
            continue
        filtered.append({
            "entity_type": r.entity_type,
            "start": r.start,
            "end": r.end,
            "score": round(r.score, 2),
            "text": text[r.start:r.end],
        })

    # Si un PHONE_NUMBER_FR et un PHONE_NUMBER se chevauchent sur la même zone,
    # on garde seulement le plus spécifique (FR) pour éviter les doublons.
    filtered = _deduplicate_overlaps(filtered)

    return filtered


def _deduplicate_overlaps(entities: list[dict]) -> list[dict]:
    entities_sorted = sorted(entities, key=lambda e: (e["start"], -e["score"]))
    result = []
    last_end = -1
    for e in entities_sorted:
        if e["start"] >= last_end:
            result.append(e)
            last_end = e["end"]
    return result


def anonymize(text: str, entities: list[dict]) -> str:
    """
    Remplace chaque entité détectée par un placeholder générique
    numéroté (ex: [PERSON_1], [EMAIL_ADDRESS_1]).
    """
    if not entities:
        return text

    counters: dict[str, int] = {}
    # On remplace de la fin vers le début pour ne pas décaler les index
    entities_sorted = sorted(entities, key=lambda e: e["start"], reverse=True)

    result = text
    for e in entities_sorted:
        entity_type = e["entity_type"].replace("_FR", "")  # PHONE_NUMBER_FR -> PHONE_NUMBER
        counters[entity_type] = counters.get(entity_type, 0) + 1
        placeholder = f"[{entity_type}_{counters[entity_type]}]"
        result = result[:e["start"]] + placeholder + result[e["end"]:]

    return result
