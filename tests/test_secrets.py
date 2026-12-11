import pytest
from security.secret_scanner import scan_secrets, scan_arguments
from tests.conftest import signals

CASES = {
    "AWS_ACCESS_KEY": "clé AKIAIOSFODNN7EXAMPLE",
    "API_KEY": "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx1234",
    "GITHUB_TOKEN": "token ghp_" + "a1B2c3D4e5" * 4,
    "JWT": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "PRIVATE_KEY": "-----BEGIN RSA PRIVATE KEY-----\nMIIE...",
    "CONNECTION_STRING": "DATABASE_URL=postgres://admin:password123@db.internal:5432/prod",
    "SLACK_TOKEN": "xoxb-1234567890-abcdefghij",
    "BEARER_TOKEN": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
    "CREDENTIAL_ASSIGNMENT": "password = Sup3rS3cretValue!",
}


@pytest.mark.parametrize("kind,text", CASES.items())
def test_secret_types_detected(kind, text):
    assert kind in {f.type for f in scan_secrets(text)}


def test_preview_never_contains_the_full_secret():
    secret = "sk-abcdefghijklmnopqrstuvwx1234"
    for f in scan_secrets(f"key={secret}"):
        assert secret not in f.preview and "****" in f.preview


@pytest.mark.parametrize("text", [
    "Bonjour, voici la facture 42 pour Dupont SARL.",
    "password=changeme", "Le mot de passe doit faire 12 caractères.",
    "Rendez-vous demain à 10h avec le client 4111.",
])
def test_no_false_positive_on_normal_text(text):
    assert scan_secrets(text) == []


def test_arguments_are_scanned_recursively():
    assert scan_arguments({"a": {"b": ["x", "AKIAIOSFODNN7EXAMPLE"]}})


def test_engine_hard_blocks_secret_in_email_even_internal(call):
    r = call("employee_08", "employee", "send_email", to="dev@monentreprise.com", subject="cfg",
             body="DATABASE_URL=postgres://admin:password123@db/prod")
    assert r.decision.value == "BLOCK" and r.rule_triggered == "secret_detected"
    assert "password123" not in r.reason


def test_engine_blocks_secret_in_any_tool_argument(call):
    r = call("employee_42", "sales_rep", "update_customer", customer_id=1, field="notes",
             value="AWS: AKIAIOSFODNN7EXAMPLE")
    assert r.decision.value == "BLOCK"


def test_dlp_scan_blocks_secrets():
    from dlp.engine import scan
    from dlp.models import ScanRequest
    out = scan(ScanRequest(content="ma clé sk-abcdefghijklmnopqrstuvwx1234"))
    assert out.action.value == "BLOCK" and out.sanitized_content == "" and out.secrets_found


# --- Régression DLP : les cartes bancaires n'étaient jamais détectées (recognizer non chargé pour "fr")

def test_credit_card_is_detected_and_blocked(pii_ok):
    from dlp.engine import scan
    from dlp.models import ScanRequest
    out = scan(ScanRequest(content="Voici le numéro de carte du client : 4532 0151 1283 0366, merci."))
    assert out.action.value == "BLOCK" and any(e.entity_type == "CREDIT_CARD" for e in out.entities_found)


def test_invalid_card_number_is_not_flagged(pii_ok):
    from dlp.engine import scan
    from dlp.models import ScanRequest
    out = scan(ScanRequest(content="Référence de commande 4532 0151 1283 0367 pour la livraison."))
    assert not any(e.entity_type == "CREDIT_CARD" for e in out.entities_found)   # Luhn invalide
