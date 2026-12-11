"""
Analyse STRICTE des destinataires.

Bug corrigé : l'ancienne version faisait `destination.endswith("@monentreprise.com")`
sur la chaîne brute. Une valeur comme
    "attacker@evil.com, bob@monentreprise.com"
se terminait bien par le domaine interne et passait donc pour "interne".

Règle ici : on découpe la chaîne en destinataires, chacun doit être une adresse
"nue" (pas de nom d'affichage, pas de chevrons, pas de guillemets), et son domaine
doit être EXACTEMENT un domaine interne (ou un sous-domaine). Au moindre doute,
la destination est considérée comme externe (fail-closed).
"""

import re

from config import INTERNAL_DOMAINS

_SPLIT = re.compile(r"[,;\s]+")
_BARE_ADDRESS = re.compile(r"^[A-Za-z0-9._%+\-']+@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)$")


def split_recipients(value: str | None) -> list[str]:
    if not value:
        return []
    return [part for part in _SPLIT.split(value.strip()) if part]


def _domain_is_internal(domain: str, internal_domains: list[str]) -> bool:
    domain = domain.lower()
    return any(domain == d or domain.endswith("." + d) for d in internal_domains)


def is_internal_address(address: str, internal_domains: list[str] | None = None) -> bool:
    internal_domains = internal_domains or INTERNAL_DOMAINS
    match = _BARE_ADDRESS.match(address)
    if not match:
        return False  # forme inhabituelle -> traitée comme externe
    return _domain_is_internal(match.group(1), internal_domains)


def has_external_recipient(value: str | None, internal_domains: list[str] | None = None) -> bool:
    """True si au moins UN destinataire est externe, mal formé ou ambigu."""
    recipients = split_recipients(value)
    if not recipients:
        return False
    return any(not is_internal_address(r, internal_domains) for r in recipients)
