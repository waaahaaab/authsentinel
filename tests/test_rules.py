"""
test_rules.py — Vérifie que les règles de détection (rules.py)
produisent les bonnes alertes sur les bons événements.

Focus Jour 1.5 : NewUserRule et SuFailedRule.
Les AuthEvent sont construits à la main, sans passer par parse_line
(le parsing est déjà couvert par test_parser.py).
"""

from datetime import datetime, timedelta

from authsentinel.parser import AuthEvent
from authsentinel.rules import NewUserRule, SuFailedRule


# Timestamp de référence pour tous les tests (même format que auth.log)
BASE = datetime.fromisoformat("2026-08-05T21:12:53.922295+01:00")


def make_event(event_type: str, user=None, ip=None, timestamp=None) -> AuthEvent:
    """Fabrique un AuthEvent de test avec des valeurs par défaut pratiques."""
    if timestamp is None:
        timestamp = BASE
    return AuthEvent(
        timestamp=timestamp,
        event_type=event_type,
        user=user,
        ip=ip,
        raw_line="ligne de test",
    )


# --- NewUserRule ---

def test_new_user_alerte_immediate():
    rule = NewUserRule()
    event = make_event("new_user", user="hacker")
    alert = rule.check(event)
    assert alert is not None
    assert alert.severity == "HIGH"
    assert alert.rule_name == "New User"
    assert alert.source_event is event


def test_new_user_pas_d_alerte_sur_autres_evenements():
    rule = NewUserRule()
    assert rule.check(make_event("failed_password", user="wahab", ip="1.2.3.4")) is None
    assert rule.check(make_event("accepted_password", user="wahab", ip="1.2.3.4")) is None
    assert rule.check(make_event("sudo_command", user="wahab")) is None


def test_new_user_pas_de_deduplication():
    # Même username recréé : chaque événement new_user doit alerter (choix A)
    rule = NewUserRule()
    assert rule.check(make_event("new_user", user="backdoor")) is not None
    assert rule.check(make_event("new_user", user="backdoor")) is not None


# --- SuFailedRule ---

def test_su_failed_pas_d_alerte_sous_le_seuil():
    rule = SuFailedRule(max_attempts=3, window_seconds=60)
    assert rule.check(make_event("failed_su", user="toto", timestamp=BASE)) is None
    assert rule.check(make_event("failed_su", user="toto", timestamp=BASE + timedelta(seconds=10))) is None


def test_su_failed_alerte_au_3e_echec():
    rule = SuFailedRule(max_attempts=3, window_seconds=60)
    alert = None
    for i in range(3):
        alert = rule.check(make_event("failed_su", user="toto", timestamp=BASE + timedelta(seconds=i)))
    assert alert is not None
    assert alert.severity == "MEDIUM"
    assert alert.rule_name == "Failed SU"
    assert "toto" in alert.message


def test_su_failed_comptage_par_user():
    # 2 échecs de toto + 1 échec de titi : aucun n'atteint le seuil de 3
    rule = SuFailedRule(max_attempts=3, window_seconds=60)
    assert rule.check(make_event("failed_su", user="toto", timestamp=BASE)) is None
    assert rule.check(make_event("failed_su", user="toto", timestamp=BASE + timedelta(seconds=5))) is None
    assert rule.check(make_event("failed_su", user="titi", timestamp=BASE + timedelta(seconds=10))) is None


def test_su_failed_fenetre_glissante():
    # 2 échecs rapprochés, puis 61s d'attente : les 2 premiers sont sortis
    # de la fenêtre de 60s, donc le 3e échec ne doit PAS déclencher d'alerte
    rule = SuFailedRule(max_attempts=3, window_seconds=60)
    rule.check(make_event("failed_su", user="toto", timestamp=BASE))
    rule.check(make_event("failed_su", user="toto", timestamp=BASE + timedelta(seconds=1)))
    alert = rule.check(make_event("failed_su", user="toto", timestamp=BASE + timedelta(seconds=61)))
    assert alert is None


def test_su_failed_alerte_repetee_apres_seuil():
    # Comme BruteForce : une alerte à chaque tentative une fois le seuil atteint
    rule = SuFailedRule(max_attempts=3, window_seconds=60)
    alert = None
    for i in range(4):
        alert = rule.check(make_event("failed_su", user="toto", timestamp=BASE + timedelta(seconds=i)))
    assert alert is not None  # le 4e échec alerte encore


def test_su_failed_ignore_autres_evenements():
    rule = SuFailedRule()
    assert rule.check(make_event("failed_password", user="toto", ip="1.2.3.4")) is None
    assert rule.check(make_event("accepted_password", user="toto", ip="1.2.3.4")) is None
