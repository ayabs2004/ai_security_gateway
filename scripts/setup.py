"""
Installation reproductible : dépendances + modèle spaCy + vérification. Aucune étape cachée.

    python scripts/setup.py            # installe requirements-dev.txt (+ modèle spaCy) puis vérifie
    python scripts/setup.py --check    # vérifie seulement (n'installe rien)

Équivalent manuel :
    pip install -r requirements-dev.txt        # inclut le modèle spaCy français (URL dans requirements.txt)
    pytest
"""

import argparse
import importlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = ["fastapi", "uvicorn", "pydantic", "sklearn", "numpy", "presidio_analyzer", "spacy", "langchain", "pytest", "httpx", "fakeredis"]
SPACY_MODEL = "fr_core_news_sm"


def pip(*args: str) -> None:
    subprocess.check_call([sys.executable, "-m", "pip", *args])


def install() -> None:
    pip("install", "-r", str(ROOT / "requirements-dev.txt"))
    if not spacy_model_ok():   # repli si l'URL directe est bloquée (proxy, hors-ligne partiel)
        print(f"modèle {SPACY_MODEL} absent : tentative via `spacy download`")
        subprocess.check_call([sys.executable, "-m", "spacy", "download", SPACY_MODEL])


def spacy_model_ok() -> bool:
    try:
        import spacy
        spacy.load(SPACY_MODEL)
        return True
    except Exception:
        return False


def check() -> int:
    problems = []
    if sys.version_info < (3, 10):
        problems.append(f"Python >= 3.10 requis (trouvé {sys.version.split()[0]})")
    for module in REQUIRED:
        try:
            importlib.import_module(module)
        except ImportError:
            problems.append(f"module manquant : {module}")
    if not spacy_model_ok():
        problems.append(f"modèle spaCy {SPACY_MODEL} manquant (scan PII désactivé ; le reste fonctionne) : python -m spacy download {SPACY_MODEL}")
    for line in problems:
        print("✗", line)
    if not problems:
        print("✓ environnement complet : lance `pytest`")
    return 1 if problems else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="vérifie sans installer")
    args = ap.parse_args()
    if not args.check:
        install()
    sys.exit(check())
