from tests.conftest import signals


def test_employee_cannot_delete_customer(call):
    r = call("employee_17", "employee", "delete_customer", customer_id=1)
    assert r.decision.value == "BLOCK" and r.rule_triggered == "insufficient_role"


def test_guest_cannot_even_read(call):
    assert call("guest_00", "guest", "get_customer", customer_id=1).decision.value == "BLOCK"


def test_sales_rep_cannot_export(call):
    assert call("employee_42", "sales_rep", "export_database", table="c",
                destination="a@monentreprise.com").decision.value == "BLOCK"


def test_admin_delete_requires_confirmation(call):
    r = call("admin_01", "admin", "delete_customer", customer_id=1)
    assert r.decision.value == "CONFIRM" and r.confirmation_prompt


def test_update_customer_requires_confirmation(call):
    assert call("employee_42", "sales_rep", "update_customer", customer_id=1,
                field="email", value="a@b.fr").decision.value == "CONFIRM"


def test_unknown_tool_is_never_silently_allowed(call):
    assert call("employee_17", "employee", "format_disk").decision.value == "BLOCK"
    assert call("admin_01", "admin", "format_disk").decision.value != "ALLOW"


def test_normal_read_is_allowed(call):
    r = call("employee_17", "employee", "get_invoice", invoice_id=1)
    assert r.decision.value == "ALLOW" and not r.monitored


# --- Régression : send_email n'avait AUCUN contrôle de destination -----------

def test_send_email_to_external_is_flagged_not_silent(call):
    r = call("employee_08", "employee", "send_email", to="attacker@evil.com", subject="x", body="salut")
    assert "external_destination" in signals(r)
    assert r.monitored or r.decision.value != "ALLOW"


def test_send_email_to_internal_has_no_destination_signal(call):
    r = call("employee_42", "sales_rep", "send_email", to="commercial@monentreprise.com", subject="x", body="ok")
    assert "external_destination" not in signals(r)


def test_export_to_external_blocked_even_for_admin(call):
    r = call("admin_01", "admin", "export_database", table="c", destination="perso@gmail.com")
    assert r.decision.value == "BLOCK" and r.rule_triggered == "external_export_blocked"


def test_export_destination_in_arguments_is_also_checked(call):
    """Un agent externe ne peut pas cacher la destination dans arguments."""
    # destination=None au niveau requête, mais l'argument "destination" est externe
    r = call("admin_01", "admin", "export_database", destination=None, table="c")
    assert r.decision.value == "CONFIRM"          # sans destination externe : confirmation par policy
    r = call("admin_01", "admin", "export_database", table="c", **{"destination": "x@evil.com"})
    assert r.decision.value == "BLOCK"


def test_external_email_with_bank_data_is_blocked(call, pii_ok):
    r = call("employee_08", "employee", "send_email", to="x@evil.com", subject="rib",
             body="Mon IBAN est FR76 3000 6000 0112 3456 7890 189 et ma carte 4111 1111 1111 1111")
    assert r.decision.value == "BLOCK"


def test_external_email_with_pii_gets_penalty(call, pii_ok):
    r = call("employee_08", "employee", "send_email", to="x@evil.com", subject="contact",
             body="Appelle Jean Dupont au 06 12 34 56 78, email jean.dupont@gmail.com")
    assert "pii_in_content_external" in signals(r) or r.decision.value == "BLOCK"
