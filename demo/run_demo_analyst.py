"""
Démo autonome du module Security Analyst.

Lancer le serveur AVANT ce script :
    uvicorn api.main:app --reload --port 8000

Puis dans un autre terminal :
    python demo/run_demo_analyst.py
"""

import sys
from pathlib import Path

import requests

sys.path.append(str(Path(__file__).resolve().parent.parent))
from demo._client import headers_for
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent))

from analyst.log_generator import generate_full_demo_logs

GATEWAY_URL = "http://localhost:8000"


def main() -> None:
    print("=" * 60)
    print("  DÉMO — AI SECURITY GATEWAY — Security Analyst")
    print("=" * 60)

    try:
        requests.get(GATEWAY_URL, timeout=2)
    except requests.exceptions.ConnectionError:
        print("\n❌ Le serveur n'est pas lancé.")
        print("   Lance d'abord : uvicorn api.main:app --reload --port 8000")
        return

    events = generate_full_demo_logs()
    print(f"\n📥 Envoi de {len(events)} événements de logs simulés "
          f"(activité normale + brute force + tentative d'exfiltration)...")

    payload = {"events": [e.model_dump() for e in events]}
    response = requests.post(f"{GATEWAY_URL}/analyze-logs", json=payload, headers=headers_for("manager_05"), timeout=15)
    incidents = response.json()

    if not incidents:
        print("\n✅ Aucun incident détecté.")
        return

    print(f"\n🚨 {len(incidents)} incident(s) détecté(s) :\n")
    for inc in incidents:
        print(f"  {inc['incident_id']} — {inc['type']}")
        print(f"    Sévérité      : {inc['severity']}")
        print(f"    MITRE ATT&CK  : {inc['mitre_id']} ({inc['mitre_name']})")
        print(f"    Utilisateur   : {inc['user']} | IP : {inc['ip']}")
        print(f"    Preuves       : {'; '.join(inc['evidence'])}")
        print(f"    Narratif      : {inc['narrative']}")
        print(f"    Recommandé    :")
        for rec in inc["recommendations"]:
            print(f"      • {rec}")
        print()

    print("=" * 60)


if __name__ == "__main__":
    main()
