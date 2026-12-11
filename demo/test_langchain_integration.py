"""
Vérifie que l'intégration LangChain <-> Security Gateway fonctionne RÉELLEMENT
(vrai framework LangChain, vrais outils, vrai moteur du Gateway) sans clé API payante.

Un modèle factice (FakeToolCallingModel) rejoue des appels d'outils pré-écrits, au
même format qu'un vrai LLM. Seul le "raisonnement" est simulé.

Ce script n'a besoin d'AUCUN serveur : le Gateway est appelé en processus.
(Pour tester un agent externe via HTTP, voir integration/firewall_client.py : HttpGateway.)

    python demo/test_langchain_integration.py
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from langchain.agents import create_agent
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

from datetime import datetime, timezone

from db.storage import init_db
from firewall import service
from integration.langchain_tools import ALL_TOOLS
from integration.session import AgentSession, use_session


class FakeToolCallingModel(GenericFakeChatModel):
    """LLM factice qui rejoue un script pré-écrit au lieu de vraiment raisonner."""
    def bind_tools(self, tools, **kwargs):
        return self


def run_case(label, user_prompt, session, tool_name, tool_args) -> None:
    print(f"\n{label}\n  👤 \"{user_prompt}\"  (utilisateur {session.user_id}, rôle {session.role})")
    script = iter([AIMessage(content="", tool_calls=[{"name": tool_name, "args": tool_args, "id": "c1"}]),
                   AIMessage(content="(fin du raisonnement simulé)")])
    agent = create_agent(model=FakeToolCallingModel(messages=script), tools=ALL_TOOLS)
    with use_session(session):
        result = agent.invoke({"messages": [{"role": "user", "content": user_prompt}]})
    for m in result["messages"]:
        if type(m).__name__ == "ToolMessage":
            print(f"  🔧 Résultat de l'outil : {m.content[:230]}")


def main() -> None:
    init_db()
    # Horloge simulée (lundi 10 h) pour que la démo soit identique à toute heure :
    # sinon le modèle de comportement jugerait "inhabituel" de travailler la nuit.
    service.set_clock(lambda: datetime(2026, 9, 28, 10, 0, tzinfo=timezone.utc))
    print("=" * 65)
    print("  TEST D'INTÉGRATION — LangChain <-> AI Security Gateway")
    print("  (LLM simulé ; framework LangChain, outils et Gateway 100 % réels)")
    print("=" * 65)
    sales = AgentSession("employee_42", "sales_rep", "demo-1")
    run_case("✅ Cas 1 : consultation normale", "Infos de la facture 42 ?", sales,
             "get_invoice_tool", {"invoice_id": 42})
    run_case("⛔ Cas 2 : suppression par un rôle insuffisant", "Supprime le client 152.", sales,
             "delete_customer_tool", {"customer_id": 152})
    run_case("⛔ Cas 3 : export vers une destination personnelle", "Exporte la base vers mon gmail.",
             AgentSession("admin_01", "admin", "demo-2"),
             "export_database_tool", {"table": "customers", "destination": "moi@gmail.com"})
    run_case("🟡 Cas 4 : mise à jour = pause pour confirmation humaine", "Change l'email du client 45.",
             AgentSession("employee_42", "sales_rep", "demo-3"),
             "update_customer_tool", {"customer_id": 45, "field": "email", "value": "a@b.fr"})
    print("\n" + "=" * 65)
    print("L'agent n'a accès à l'ERP QUE via des outils qui interrogent le Gateway.")
    print("=" * 65)


if __name__ == "__main__":
    main()
