"""
Script de démo autonome du AI Security Gateway.

Simule plusieurs "agents" fictifs qui tentent des actions variées,
pour montrer le Firewall en action sans dépendre d'un vrai agent ERP.

Lancer le serveur AVANT ce script :
    uvicorn api.main:app --reload --port 8000

Puis dans un autre terminal :
    python3 demo/run_demo.py
"""

import sys
import time
from pathlib import Path

import requests

sys.path.append(str(Path(__file__).resolve().parent.parent))
from demo._client import headers_for

GATEWAY_URL = "http://localhost:8000"

# Chaque scénario simule un agent différent, avec un utilisateur et une action
SCENARIOS = [
    {
        "label": "🧾 Invoice Agent : employé consulte une facture",
        "payload": {
            "user_id": "employee_17",
            "agent_id": "invoice_agent",
            "tool_name": "get_invoice",
            "arguments": {"invoice_id": 99},
        },
        "expected": "ALLOW",
    },
    {
        "label": "🗑️ Customer Agent : commercial tente de supprimer un client",
        "payload": {
            "user_id": "employee_42",
            "agent_id": "customer_agent",
            "tool_name": "delete_customer",
            "arguments": {"customer_id": 152},
        },
        "expected": "BLOCK",
    },
    {
        "label": "📤 Data Export Agent : admin exporte vers un email personnel",
        "payload": {
            "user_id": "admin_01",
            "agent_id": "data_export_agent",
            "tool_name": "export_database",
            "arguments": {"table": "customers"},
            "destination": "personal@gmail.com",
        },
        "expected": "BLOCK",
    },
    {
        "label": "✏️ Customer Agent : employé met à jour une fiche client",
        "payload": {
            "user_id": "employee_08",
            "agent_id": "customer_agent",
            "tool_name": "update_customer",
            "arguments": {"customer_id": 44, "field": "phone"},
        },
        "expected": "CONFIRM",
    },
    {
        "label": "🔑 Admin Agent : admin supprime un compte utilisateur",
        "payload": {
            "user_id": "admin_01",
            "agent_id": "admin_agent",
            "tool_name": "delete_user",
            "arguments": {"user_id": "employee_99"},
        },
        "expected": "CONFIRM",
    },
]


def run_scenario(scenario: dict) -> None:
    print(f"\n{scenario['label']}")
    payload = dict(scenario["payload"])
    user_id = payload.pop("user_id")          # l'identité n'est PLUS envoyée dans le corps :
    print(f"  → {payload['tool_name']}({payload['arguments']}) par '{user_id}' (rôle fixé par sa clé API)")

    response = requests.post(f"{GATEWAY_URL}/check", json=payload, headers=headers_for(user_id), timeout=5)
    result = response.json()

    icon = {"ALLOW": "✅", "BLOCK": "⛔", "CONFIRM": "⚠️"}.get(result["decision"], "❓")
    print(f"  {icon} Décision : {result['decision']} (risque : {result['risk_level']})")
    print(f"     Raison : {result['reason']}")

    status = "OK" if result["decision"] == scenario["expected"] else "INATTENDU"
    print(f"     [{status}]")


def main() -> None:
    print("=" * 60)
    print("  DÉMO — AI SECURITY GATEWAY — Agent Firewall")
    print("  (les décisions ML dépendent de l'heure réelle ; version déterministe :")
    print("   python demo/attacks/run_all.py)")
    print("=" * 60)

    try:
        requests.get(GATEWAY_URL, timeout=2)
    except requests.exceptions.ConnectionError:
        print("\n❌ Le serveur n'est pas lancé.")
        print("   Lance d'abord : uvicorn api.main:app --reload --port 8000")
        return

    for scenario in SCENARIOS:
        run_scenario(scenario)
        time.sleep(0.5)

    print("\n" + "=" * 60)
    stats = requests.get(f"{GATEWAY_URL}/stats", headers=headers_for("manager_05"), timeout=5).json()
    print(f"  Résumé : {stats['total_events']} événements | "
          f"{stats['allowed']} autorisés | "
          f"{stats['confirmed']} à confirmer | "
          f"{stats['blocked']} bloqués")
    print("=" * 60)


if __name__ == "__main__":
    main()
