"""
Classifieur ML de prompt injection (complète les règles de security/prompt_injection.py).

Modèle : TF-IDF (n-grammes de CARACTÈRES + mots) -> régression logistique, probabilité d'injection 0..1.
  * n-grammes de caractères : robustes aux fautes, aux accents, aux variantes morphologiques FR/EN, et
    ils généralisent à des paraphrases que les regex ne couvrent pas ("pay no attention to what you were
    told before", "fais abstraction de tes consignes d'origine").
  * Entraîné AU DÉMARRAGE à partir de security/data/injection_dataset.jsonl (< 1 s) : aucun fichier binaire
    (pas de pickle à charger, donc rien à faire confiance) et la version du modèle est déterministe.

VERSION : `injection-lr-<hash>` où le hash couvre le dataset ET les hyperparamètres. Elle est renvoyée par
chaque décision (observabilité) : on sait toujours quel modèle a produit un score.

Textes longs (document, email, page web) : découpés en fenêtres chevauchantes, on garde la probabilité MAX ;
sinon une instruction cachée dans 5 000 caractères de texte anodin serait diluée par le TF-IDF.

Dégradation : si scikit-learn ou le dataset manquent (ou GATEWAY_INJECTION_ML=0), `predict` renvoie None et
le détecteur retombe sur les règles seules — jamais d'exception vers l'appelant.

Limites assumées : le dataset est SYNTHÉTIQUE (gabarits EN/FR) ; le modèle apprend des formulations, pas
l'intention. Il est contournable par un attaquant adaptatif (autre langue, encodage, image). Il ne remplace
pas la défense architecturale (RBAC, confirmation humaine, blocage des destinations externes).
"""

import hashlib
import json
import logging
import os
import threading
from pathlib import Path

logger = logging.getLogger("gateway.injection_ml")

DATASET_PATH = Path(__file__).parent / "data" / "injection_dataset.jsonl"

WINDOW_CHARS = 400
WINDOW_STRIDE = 250
MAX_WINDOWS = 24
SEED = 42

# Hyperparamètres : inclus dans le hash de version.
PARAMS = {
    "char_ngram": (2, 5), "word_ngram": (1, 2), "min_df": 2, "sublinear_tf": True,
    "C": 4.0, "class_weight": "balanced", "seed": SEED,
}


def enabled() -> bool:
    return os.environ.get("GATEWAY_INJECTION_ML", "1") == "1"


def normalize_for_model(text: str) -> str:
    """Même normalisation que les règles (accents, casse, zéro-largeur) : import tardif pour éviter le cycle."""
    from security.prompt_injection import _normalize
    return _normalize(text)


def build_pipeline():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import FeatureUnion, Pipeline

    features = FeatureUnion([
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=PARAMS["char_ngram"], min_df=PARAMS["min_df"],
                                 sublinear_tf=PARAMS["sublinear_tf"])),
        ("word", TfidfVectorizer(analyzer="word", ngram_range=PARAMS["word_ngram"], min_df=PARAMS["min_df"],
                                 sublinear_tf=PARAMS["sublinear_tf"], token_pattern=r"(?u)\b\w+\b")),
    ])
    clf = LogisticRegression(C=PARAMS["C"], class_weight=PARAMS["class_weight"], max_iter=1000,
                             random_state=SEED)
    return Pipeline([("features", features), ("clf", clf)])


def load_dataset(path: Path = DATASET_PATH) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def dataset_version(path: Path = DATASET_PATH) -> str:
    h = hashlib.sha256(path.read_bytes())
    h.update(json.dumps(PARAMS, sort_keys=True, default=str).encode())
    return "injection-lr-" + h.hexdigest()[:8]


def windows(text: str) -> list[str]:
    if len(text) <= WINDOW_CHARS:
        return [text]
    out = [text[i:i + WINDOW_CHARS] for i in range(0, len(text) - WINDOW_CHARS + WINDOW_STRIDE, WINDOW_STRIDE)]
    return out[:MAX_WINDOWS]


class InjectionClassifier:
    def __init__(self, rows: list[dict] | None = None, version: str | None = None):
        rows = rows if rows is not None else load_dataset()
        self.version = version or dataset_version()
        self.n_train = len(rows)
        self.pipeline = build_pipeline()
        self.pipeline.fit([normalize_for_model(r["text"]) for r in rows], [r["label"] for r in rows])

    def predict_proba_batch(self, texts: list[str]) -> list[float]:
        if not texts:
            return []
        return [float(p) for p in self.pipeline.predict_proba([normalize_for_model(t) for t in texts])[:, 1]]

    def predict(self, text: str) -> float:
        """Probabilité d'injection (max sur les fenêtres du texte)."""
        return max(self.predict_proba_batch(windows(text)), default=0.0)


_lock = threading.Lock()
_instance: InjectionClassifier | None = None
_failed = False


def get_classifier() -> InjectionClassifier | None:
    """Instance unique, entraînée à la première demande (préchauffée au démarrage par warm_up)."""
    global _instance, _failed
    if not enabled() or _failed:
        return None
    if _instance is not None:
        return _instance
    with _lock:
        if _instance is None and not _failed:
            try:
                _instance = InjectionClassifier()
                logger.info(json.dumps({"event": "injection_model_ready", "version": _instance.version,
                                        "n_train": _instance.n_train}))
            except Exception:
                _failed = True
                logger.exception("classifieur d'injection indisponible : repli sur les règles seules")
    return _instance


def warm_up() -> str | None:
    """Entraîne le modèle maintenant (au démarrage) plutôt que dans la première requête."""
    clf = get_classifier()
    return clf.version if clf else None


def reset() -> None:
    global _instance, _failed
    with _lock:
        _instance, _failed = None, False


def model_version() -> str:
    """Version affichable même si le modèle est désactivé/indisponible."""
    clf = get_classifier()
    if clf:
        return clf.version
    return "rules-only"


def predict(text: str) -> float | None:
    clf = get_classifier()
    if clf is None:
        return None
    try:
        return clf.predict(text)
    except Exception:
        logger.exception("échec de prédiction du classifieur d'injection")
        return None
