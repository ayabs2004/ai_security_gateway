"""
Détection de SECRETS (clés API, tokens, clés privées, chaînes de connexion...).

Complète le DLP : Presidio détecte des données PERSONNELLES (noms, emails, IBAN),
mais pas une clé AWS ou un mot de passe de base de données — or c'est exactement
ce qu'un agent IA risque de recopier dans un mail ou un prompt.

Pur regex, aucune dépendance lourde : rapide, testable, sans modèle à charger.

Le scanner ne renvoie JAMAIS le secret en clair : seulement un aperçu masqué,
pour que les logs du Gateway ne deviennent pas eux-mêmes une fuite.
"""

import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretFinding:
    type: str
    preview: str  # ex: "AKIA****MPLE"
    start: int
    end: int


# (type, regex). Les motifs sont volontairement précis pour limiter les faux positifs.
_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS_SECRET_KEY", re.compile(
        r"(?i)aws[_\-\s]?secret[_\-\s]?(?:access[_\-\s]?)?key\W{0,4}([A-Za-z0-9/+=]{40})\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("API_KEY", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,}\b")),
    ("STRIPE_KEY", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("CONNECTION_STRING", re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?|mssql)://[^\s:/@]+:[^\s@]+@[^\s]+")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    # Affectation générique : password=..., secret: "...", api_key = ...
    ("CREDENTIAL_ASSIGNMENT", re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|api[_\-]?key|access[_\-]?token|auth[_\-]?token)\b"
        r"\s*[:=]\s*['\"]?([^\s'\"]{6,})")),
]

# Valeurs d'exemple qui ne sont pas de vrais secrets.
_PLACEHOLDERS = {"changeme", "password", "yourpassword", "your_password", "xxxxxxxx", "********",
                 "<password>", "${password}", "example", "secret", "none", "null", "redacted"}


def _mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}****{value[-4:]}"


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {c: value.count(c) for c in set(value)}
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())


def scan_secrets(text: str) -> list[SecretFinding]:
    """Retourne les secrets trouvés dans `text` (sans jamais les exposer en clair)."""
    if not text:
        return []

    findings: list[SecretFinding] = []
    covered: list[tuple[int, int]] = []

    for secret_type, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            start, end = m.span()
            # évite de compter deux fois la même zone (ex: sk-ant-... vu aussi comme API_KEY)
            if any(start < c_end and end > c_start for c_start, c_end in covered):
                continue

            matched = m.group(1) if m.groups() and m.group(1) else m.group(0)

            if secret_type == "CREDENTIAL_ASSIGNMENT":
                if matched.lower().strip("<>{}$") in _PLACEHOLDERS:
                    continue

            findings.append(SecretFinding(secret_type, _mask(matched), start, end))
            covered.append((start, end))

    return findings


def scan_arguments(arguments: dict) -> list[SecretFinding]:
    """Scanne toutes les valeurs texte d'un dict d'arguments d'outil (récursif)."""
    findings: list[SecretFinding] = []

    def walk(value):
        if isinstance(value, str):
            findings.extend(scan_secrets(value))
        elif isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, (list, tuple)):
            for v in value:
                walk(v)

    walk(arguments)
    return findings
