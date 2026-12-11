"""
Démo autonome du module Data Leak Prevention.

Lancer le serveur AVANT ce script :
    uvicorn api.main:app --reload --port 8000

Puis dans un autre terminal :
    python demo/run_demo_dlp.py
"""

import sys
from pathlib import Path

import requests

sys.path.append(str(Path(__file__).resolve().parent.parent))
from demo._client import headers_for

GATEWAY_URL = "http://localhost:8000"

SCENARIOS = [
    {
        "label": "💬 Question banale sans donnée sensible",
        "content": "Peux-tu me faire un résumé des ventes du mois de septembre ?",
        "expected": "ALLOW",
    },
    {
        "label": "📇 Message contenant un email et un téléphone",
        "content": "Contacte Jean Dupont au 06 12 34 56 78 ou par email jean.dupont@email.com pour le suivi.",
        "expected": "SANITIZE",
    },
    {
        "label": "💳 Message contenant un numéro de carte bancaire",
        "content": "Voici le numéro de carte du client : 4532 0151 1283 0366, merci de vérifier.",
        "expected": "BLOCK",
    },
    {
        "label": "📦 Export massif simulé (15 fiches clients d'un coup)",
        "content": ". ".join(
            f"Client {i}: contact au 0{i % 9 + 1} 12 34 56 7{i % 10} "
            f"ou email client{i}@email.com"
            for i in range(15)
        ),
        "expected": "BLOCK",
    },
    {
        "label": "🔑 Configuration contenant des secrets (clé API + mot de passe BDD)",
        "content": "DATABASE_URL=postgres://admin:password123@db.internal/prod\n"
                   "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx1234",
        "expected": "BLOCK",
    },
]


def run_scenario(scenario: dict) -> None:
    print(f"\n{scenario['label']}")
    preview = scenario["content"][:70] + ("..." if len(scenario["content"]) > 70 else "")
    print(f"  → Contenu envoyé : \"{preview}\"")

    response = requests.post(f"{GATEWAY_URL}/scan", json={
        "content": scenario["content"],
    }, headers=headers_for("employee_17"), timeout=5)
    result = response.json()

    icon = {"ALLOW": "✅", "SANITIZE": "🧼", "BLOCK": "⛔"}.get(result["action"], "❓")
    print(f"  {icon} Action : {result['action']} (sensibilité : {result['sensitivity_score']})")
    print(f"     Entités détectées : {result['entities_found']}")
    print(f"     Raison : {result['reason']}")
    if result["action"] == "SANITIZE":
        print(f"     Contenu anonymisé : \"{result['sanitized_content']}\"")

    status = "OK" if result["action"] == scenario["expected"] else "INATTENDU"
    print(f"     [{status}]")


def main() -> None:
    print("=" * 60)
    print("  DÉMO — AI SECURITY GATEWAY — Data Leak Prevention")
    print("=" * 60)

    try:
        requests.get(GATEWAY_URL, timeout=2)
    except requests.exceptions.ConnectionError:
        print("\n❌ Le serveur n'est pas lancé.")
        print("   Lance d'abord : uvicorn api.main:app --reload --port 8000")
        return

    for scenario in SCENARIOS:
        run_scenario(scenario)

    print("\n" + "=" * 60)


if __name__ == "__main__":
    main()
