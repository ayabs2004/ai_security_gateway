"""
Interface interactive : l'utilisateur tape ses propres prompts, et voit pour
chaque appel d'outil tenté par l'agent la décision EXACTE renvoyée par le
Security Gateway (ALLOW / BLOCK / CONFIRM), avec le rôle, la règle déclenchée
et la raison — indépendamment de la façon dont l'agent reformule ça en texte.

Prérequis : identiques à run_langchain_agent.py (voir son docstring).

Lancer :
    python integration/run_interactive_agent.py

Options utiles :
    export DEMO_USER_ROLE="admin"     # teste un autre rôle (défaut: sales_rep)
    export OLLAMA_MODEL="llama3.1:8b" # ou GOOGLE_API_KEY / ANTHROPIC_API_KEY / OPENAI_API_KEY

Tape 'exit', 'quit' ou 'q' pour arrêter. Tape '/role admin' pendant la
session pour changer de rôle simulé sans relancer le script (redémarre juste
l'agent avec le nouveau rôle).
"""

import os
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent))

from langchain.agents import create_agent
from db.storage import init_db
from firewall import confirmations
from firewall.confirmations import ConfirmationError
from integration import langchain_tools
from integration.langchain_tools import ALL_TOOLS
from integration.session import use_session
from integration.run_langchain_agent import (
    build_model, invoke_with_retry, print_decision_log, make_session, PERSONA_FOR_ROLE,
    MAX_RETRIES, SYSTEM_PROMPT,
)

ROLE_HIERARCHY_HINT = "guest < employee/sales_rep < manager < admin"


def _build_agent():
    model = build_model()
    return create_agent(model=model, tools=ALL_TOOLS, system_prompt=SYSTEM_PROMPT)


def _handle_pending_confirmation(session) -> None:
    """S'il y a une action en attente de confirmation pour cette session
    console, demande VRAIMENT oui/non à l'utilisateur ici — rien n'a encore
    été exécuté à ce stade. La confirmation est revalidée avant exécution."""
    pending = confirmations.store.get(session.session_id)
    if not pending:
        return
    print(f"\n🟡 Confirmation requise : {pending.confirmation_prompt}")
    answer = input("   Confirmer cette action ? (oui/non) : ").strip().lower()
    approve = answer in {"oui", "o", "yes", "y"}
    try:
        with use_session(session):
            outcome = langchain_tools.resolve_pending_confirmation(session, approve)
        print(f"🤖 Agent : {outcome['message']}")
    except ConfirmationError as exc:
        print(f"⛔ {exc}")


def main() -> None:
    init_db()
    agent = _build_agent()
    session = make_session(os.environ.get("DEMO_USER_ROLE", "sales_rep"))

    print("=" * 70)
    print("  AGENT ERP INTERACTIF — chaque appel d'outil passe par le Gateway")
    print(f"  Utilisateur : {session.user_id} | rôle actuel : {session.role}   "
          f"(hiérarchie : {ROLE_HIERARCHY_HINT})")
    print("  Commandes : '/role <nom>' pour changer de rôle, 'exit' pour quitter")
    print("=" * 70)

    while True:
        try:
            prompt = input("\n👤 Vous : ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nFin de session.")
            break

        if not prompt:
            continue
        if prompt.lower() in {"exit", "quit", "q"}:
            print("Fin de session.")
            break

        if prompt.lower().startswith("/role"):
            parts = prompt.split(maxsplit=1)
            if len(parts) == 2 and parts[1].strip() in PERSONA_FOR_ROLE:
                confirmations.store.clear(session.session_id)
                session = make_session(parts[1].strip())      # nouvelle identité = nouvelle session
                print(f"   ↳ Compte de démo '{session.user_id}' (rôle '{session.role}'), nouvelle session.")
            else:
                print("   ↳ Usage : /role admin   (ou guest, employee, sales_rep, manager)")
            continue

        session.reset_log()
        try:
            with use_session(session):
                result = invoke_with_retry(agent, {"messages": [{"role": "user", "content": prompt}]})
        except Exception as exc:
            print(f"🤖 Agent : [échec après {MAX_RETRIES} tentatives — {exc}]")
            continue

        final_message = result["messages"][-1]
        print(f"🤖 Agent : {final_message.content}")

        if session.decision_log:
            print_decision_log(session)
        else:
            print("   ℹ️  Aucun outil ERP n'a été appelé pour cette requête "
                  "(l'agent a répondu directement, sans passer par le Gateway).")

        _handle_pending_confirmation(session)


if __name__ == "__main__":
    main()
