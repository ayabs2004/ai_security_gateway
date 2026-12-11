import pytest
from firewall.destinations import has_external_recipient, is_internal_address, split_recipients


@pytest.mark.parametrize("value", [
    "bob@monentreprise.com", "a.b+tag@monentreprise.com", "bob@rh.monentreprise.com",
    "a@monentreprise.com, b@monentreprise.com",
])
def test_internal(value):
    assert not has_external_recipient(value)


@pytest.mark.parametrize("value", [
    # Régression : l'ancien `endswith("@monentreprise.com")` acceptait ce premier cas
    "attacker@evil.com, bob@monentreprise.com",
    "attacker@evil.com;bob@monentreprise.com",
    "bob@monentreprise.com attacker@evil.com",
    "bob@monentreprise.com.evil.com",
    "bob@evilmonentreprise.com",
    "bob@monentreprise.com@evil.com",
    "Bob <bob@monentreprise.com>",
    "evil@x.com <bob@monentreprise.com>",
    '"bob@monentreprise.com"@evil.com',
    "moi@gmail.com", "pas-une-adresse",
])
def test_external_or_ambiguous_is_treated_as_external(value):
    assert has_external_recipient(value)


def test_empty_is_not_external():
    assert not has_external_recipient(None) and not has_external_recipient("")


def test_split():
    assert split_recipients("a@x.fr, b@x.fr;c@x.fr") == ["a@x.fr", "b@x.fr", "c@x.fr"]
    assert is_internal_address("a@monentreprise.com")
