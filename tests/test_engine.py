"""
test_engine.py — Vérifie que le moteur (engine.py) lit le fichier,
parse les lignes, applique les règles et récupère les alertes.

tmp_path (fixture pytest) crée un faux auth.log dans un dossier
temporaire : aucun vrai log ni droit sudo nécessaire.
Pour tester watch(), un thread écrit dans le fichier pendant que
le générateur tourne.
"""

import threading
import time
from datetime import datetime, timedelta

from authsentinel.engine import AuthSentinelEngine
from authsentinel.rules import NewUserRule


BASE = datetime.fromisoformat("2026-08-05T21:12:53.922295+01:00")


# --- Fabriques de lignes (vrai format auth.log) ---

def ligne_failed_password(ts, ip="1.2.3.4", port=40000):
    return f"{ts.isoformat()} WAHAB sshd-session[123]: Failed password for toto from {ip} port {port} ssh2"


def ligne_accepted_password(ts, ip="5.6.7.8", port=41000):
    return f"{ts.isoformat()} WAHAB sshd-session[124]: Accepted password for toto from {ip} port {port} ssh2"


def ligne_new_user(user="backdoor"):
    return f"{BASE.isoformat()} WAHAB useradd[200]: new user: name={user}, UID=1002, GID=1002, home=/home/{user}, shell=/bin/bash"


def ligne_failed_su(ts, user="titi"):
    return f"{ts.isoformat()} WAHAB su[300]: FAILED SU (to root) {user} on pts/1"


# --- process_line ---

def test_process_line_bruit_aucune_alerte():
    engine = AuthSentinelEngine()
    # Une session normale : aucun règle ne s'y intéresse
    assert engine.process_line(
        f"{BASE.isoformat()} WAHAB sudo: wahab : TTY=pts/0 ; PWD=/home/wahab ; USER=root ; COMMAND=/bin/ls"
    ) == []
    # Une ligne qui ne matche aucun pattern : ignorée par le parser
    assert engine.process_line(
        f"{BASE.isoformat()} WAHAB systemd-logind[500]: New seat seat0."
    ) == []


def test_process_line_bruteforce_alerte_sur_5e_echec():
    engine = AuthSentinelEngine()
    for i in range(4):
        assert engine.process_line(ligne_failed_password(BASE + timedelta(seconds=i), ip="9.9.9.9")) == []
    alerts = engine.process_line(ligne_failed_password(BASE + timedelta(seconds=4), ip="9.9.9.9"))
    assert len(alerts) == 1
    assert alerts[0].severity == "CRITICAL"
    assert alerts[0].rule_name == "BruteForce SSH"


# --- process_file (one-shot) ---

def test_process_file_toutes_les_alertes(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("\n".join([
        ligne_new_user(),                                                   # -> New User
        ligne_accepted_password(BASE, ip="203.0.113.7"),                    # -> New IP
        ligne_failed_su(BASE + timedelta(seconds=1)),                       # échec 1
        ligne_failed_su(BASE + timedelta(seconds=2)),                       # échec 2
        ligne_failed_su(BASE + timedelta(seconds=3)),                       # -> Failed SU
        f"{BASE.isoformat()} WAHAB systemd-logind[500]: bruit",            # rien
    ]) + "\n", encoding="utf-8")

    engine = AuthSentinelEngine(log_path=str(log))
    alerts = engine.process_file()

    assert len(alerts) == 3
    assert {a.rule_name for a in alerts} == {"New User", "New IP", "Failed SU"}


def test_process_file_fichier_vide(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")
    engine = AuthSentinelEngine(log_path=str(log))
    assert engine.process_file() == []


def test_engine_regles_injectees(tmp_path):
    # On injecte SEULEMENT NewUserRule : le failed_su ne doit plus alerter
    log = tmp_path / "auth.log"
    log.write_text(ligne_failed_su(BASE) + "\n" + ligne_new_user() + "\n", encoding="utf-8")
    engine = AuthSentinelEngine(log_path=str(log), rules=[NewUserRule()])
    alerts = engine.process_file()
    assert len(alerts) == 1
    assert alerts[0].rule_name == "New User"


# --- watch (temps réel) ---

def test_watch_detecte_les_nouvelles_lignes(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")
    engine = AuthSentinelEngine(log_path=str(log))

    def ecrire_apres_delai():
        time.sleep(0.3)  # laisse le temps au watch de se placer à la fin
        with open(log, "a", encoding="utf-8") as f:
            f.write(ligne_new_user() + "\n")

    threading.Thread(target=ecrire_apres_delai, daemon=True).start()

    alert = next(engine.watch(poll_interval=0.05))  # bloque jusqu'à la 1re alerte
    assert alert.rule_name == "New User"
    assert alert.severity == "HIGH"


def test_watch_fragment_incomplet(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")
    engine = AuthSentinelEngine(log_path=str(log))

    full_line = ligne_new_user()

    def ecrire_en_2_morceaux():
        time.sleep(0.3)
        with open(log, "a", encoding="utf-8") as f:
            f.write(full_line[:40])       # 1er morceau, SANS \n
        time.sleep(0.3)
        with open(log, "a", encoding="utf-8") as f:
            f.write(full_line[40:] + "\n")  # 2e morceau, ligne complète

    threading.Thread(target=ecrire_en_2_morceaux, daemon=True).start()

    # L'alerte ne doit arriver qu'une fois la ligne reconstituée
    alert = next(engine.watch(poll_interval=0.05))
    assert alert.rule_name == "New User"
