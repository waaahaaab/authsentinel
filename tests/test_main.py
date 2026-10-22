"""
test_main.py — Vérifie le formatage des alertes pour l'affichage CLI.

On teste formater_alerte() : fonction pure, sans print.
Les Alert sont construites à la main (l'engine est déjà couvert).
"""

from datetime import datetime

from authsentinel.parser import AuthEvent
from authsentinel.rules import Alert
from main import formater_alerte, SEVERITY_COLORS, RESET


BASE = datetime.fromisoformat("2026-08-05T21:12:53.922295+01:00")


def make_alert(severity="HIGH", rule_name="New User", message="message de test"):
    event = AuthEvent(timestamp=BASE, event_type="new_user", user="toto", raw_line="ligne")
    return Alert(
        severity=severity,
        rule_name=rule_name,
        message=message,
        timestamp=BASE,
        source_event=event,
    )


def test_formater_alerte_contient_les_infos():
    text = formater_alerte(make_alert())
    assert "2026-08-05 21:12:53" in text
    assert "HIGH" in text
    assert "[New User]" in text
    assert "message de test" in text


def test_formater_alerte_couleur_selon_severite():
    text = formater_alerte(make_alert(severity="CRITICAL"))
    assert SEVERITY_COLORS["CRITICAL"] in text


def test_formater_alerte_termine_par_reset():
    # Chaque ligne colorée doit se terminer par RESET pour ne pas
    # "déborder" sur le reste du terminal
    text = formater_alerte(make_alert())
    assert text.endswith(RESET)


def test_formater_alerte_sur_2_lignes():
    text = formater_alerte(make_alert())
    assert text.count("\n") == 1  # en-tête + message


def test_formater_alerte_severite_inconnue():
    # Sévérité hors grille : pas de couleur, mais pas de crash
    text = formater_alerte(make_alert(severity="BIZARRE"))
    assert "BIZARRE" in text
    assert RESET in text
