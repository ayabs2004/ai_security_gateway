from analyst.models import LogEvent
from analyst.rules import detect_mass_export_attempt


def _export(destination):
    return LogEvent(timestamp="2026-09-28T10:00:00Z", event_type="agent_tool_call", user="u", ip="1.1.1.1",
                    extra={"tool_name": "export_database", "destination": destination})


def test_external_export_is_detected_whatever_the_provider():
    assert detect_mass_export_attempt([_export("x@gmail.com")])
    assert detect_mass_export_attempt([_export("x@societe-inconnue.io")])   # l'ancienne règle le ratait


def test_internal_export_is_not_flagged():
    assert not detect_mass_export_attempt([_export("archives@monentreprise.com")])


def test_missing_or_null_destination_does_not_crash():
    """Régression : `a and b or c or d` levait TypeError quand destination valait None."""
    assert detect_mass_export_attempt([_export(None)]) == []
    assert detect_mass_export_attempt([LogEvent(timestamp="t", event_type="agent_tool_call", user="u", ip="i",
                                                extra={"tool_name": "export_database"})]) == []


def test_each_detection_type_maps_to_the_expected_mitre_technique():
    """Régression : le brute force était rattaché à T1078 au lieu de T1110 (bruit lexical du TF-IDF)."""
    from analyst.engine import analyze_logs
    from datetime import datetime, timedelta, timezone
    base = datetime(2026, 9, 28, 10, tzinfo=timezone.utc)
    ev = lambda i, t, **kw: LogEvent(timestamp=(base + timedelta(seconds=i)).isoformat(), event_type=t,
                                     user="admin_01", ip="203.0.113.50", **kw)
    brute = [ev(i, "auth_failure") for i in range(7)] + [ev(8, "auth_success")]
    found = {i.type: i.mitre_id for i in analyze_logs(brute, known_ips={"10.0.0.1"})}
    assert found["Possible Brute Force Attack"] == "T1110"
    export = analyze_logs([ev(0, "agent_tool_call", extra={"tool_name": "export_database", "destination": "x@evil.com"})])
    assert export[0].mitre_id == "T1567"
