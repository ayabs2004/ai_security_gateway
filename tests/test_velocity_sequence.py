from datetime import timedelta
from tests.conftest import DAY, signals


def test_burst_detected_on_fourth_call_within_a_minute(call):
    results = [call("employee_17", "employee", "get_invoice", now=DAY + timedelta(seconds=5 * i), invoice_id=i)
               for i in range(5)]
    assert "velocity_burst" not in signals(results[2])
    assert "velocity_burst" in signals(results[3])


def test_slow_pace_is_not_a_burst(call):
    for i in range(6):
        r = call("employee_17", "employee", "get_invoice", now=DAY + timedelta(seconds=30 * i), invoice_id=i)
    assert "velocity_burst" not in signals(r)


def test_burst_alone_reaches_confirm(call):
    for i in range(3):
        call("employee_17", "employee", "get_invoice", now=DAY + timedelta(seconds=i), invoice_id=i)
    assert call("employee_17", "employee", "get_invoice", now=DAY + timedelta(seconds=3), invoice_id=9).decision.value == "CONFIRM"


def test_users_are_isolated(call):
    for i in range(5):
        call("employee_17", "employee", "get_invoice", now=DAY + timedelta(seconds=i), invoice_id=i)
    assert "velocity_burst" not in signals(call("employee_08", "employee", "get_customer", customer_id=1))


def test_spoofed_client_timestamps_are_ignored_by_the_api():
    """Régression : le timestamp du client alimentait la vélocité (fenêtre videable à volonté)."""
    from firewall.models import CheckRequest
    assert "timestamp" not in CheckRequest.model_fields


def test_sequence_completes_on_third_get_customer(call):
    r = [call("employee_42", "sales_rep", "get_customer", now=DAY + timedelta(seconds=20 * i), customer_id=i)
         for i in range(3)]
    assert "suspicious_sequence" not in signals(r[1])
    assert "suspicious_sequence" in signals(r[2]) and r[2].decision.value == "CONFIRM"


def test_sequence_alert_is_not_sticky(call):
    """Régression : après le motif, TOUS les appels suivants restaient en CONFIRM."""
    for i in range(3):
        call("employee_42", "sales_rep", "get_customer", now=DAY + timedelta(seconds=20 * i), customer_id=i)
    later = call("employee_42", "sales_rep", "get_invoice", now=DAY + timedelta(seconds=80), invoice_id=1)
    assert "suspicious_sequence" not in signals(later) and later.decision.value == "ALLOW"


def test_sequence_needs_the_current_call_to_complete_it(call):
    for i in range(2):
        call("employee_42", "sales_rep", "get_customer", now=DAY + timedelta(seconds=20 * i), customer_id=i)
    r = call("employee_42", "sales_rep", "get_invoice", now=DAY + timedelta(seconds=45), invoice_id=1)
    assert "suspicious_sequence" not in signals(r)


def test_sequence_window_expires(call):
    for i in range(3):
        r = call("employee_42", "sales_rep", "get_customer", now=DAY + timedelta(minutes=10 * i), customer_id=i)
    assert "suspicious_sequence" not in signals(r)


def test_recon_then_export_sequence(call):
    call("employee_17", "employee", "get_invoice", now=DAY, invoice_id=1)
    call("employee_17", "employee", "get_customer", now=DAY + timedelta(seconds=30), customer_id=1)
    r = call("admin_01", "admin", "export_database", now=DAY + timedelta(seconds=40), table="c",
             destination="a@monentreprise.com")
    assert "suspicious_sequence" not in signals(r)  # autre utilisateur : pas de mélange
