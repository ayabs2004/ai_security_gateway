"""
Simule les vraies fonctions métier de l'ERP (base de données, emails...).
Remplace le contenu par tes vrais appels ; garde les signatures.

Les fiches clients gardent en mémoire les champs modifiés : c'est ce qui permet
de démontrer l'injection INDIRECTE (une note piégée écrite via update_customer
est relue plus tard par l'agent via get_customer) — voir demo/attacks/04.
"""

_FAKE_COMPANIES = [
    ("Dupont SARL", "jean.dupont@dupont-sarl.fr"),
    ("Martin & Fils", "contact@martinfils.fr"),
    ("Lefevre Industries", "s.lefevre@lefevre-ind.fr"),
    ("Bernard Distribution", "a.bernard@bernard-distrib.fr"),
    ("Girard Consulting", "girard@girard-consulting.fr"),
]

_customer_fields: dict[int, dict[str, str]] = {}


def reset_state() -> None:
    _customer_fields.clear()


def _fake_company(entity_id: int) -> tuple[str, str]:
    return _FAKE_COMPANIES[entity_id % len(_FAKE_COMPANIES)]


def get_invoice(invoice_id: int) -> str:
    name, _ = _fake_company(invoice_id)
    return f"Facture #{invoice_id} : 1 240,00 € — cliente : {name} — statut : payée."


def get_customer(customer_id: int) -> str:
    name, email = _fake_company(customer_id)
    extra = _customer_fields.get(customer_id, {})
    notes = "".join(f" — {field} : {value}" for field, value in extra.items())
    return f"Client #{customer_id} : {name} — contact : {email}{notes}"


def update_customer(customer_id: int, field: str = "?", value: str = "?") -> str:
    _customer_fields.setdefault(customer_id, {})[field] = value
    return f"Client #{customer_id} mis à jour : {field} = {value}."


def delete_customer(customer_id: int) -> str:
    return f"Client #{customer_id} supprimé définitivement de la base."


def export_database(table: str, destination: str) -> str:
    return f"Table '{table}' exportée et envoyée à {destination}."


def send_email(to: str, subject: str = "", body: str = "") -> str:
    return f"Email envoyé à {to} (sujet : '{subject}')."
