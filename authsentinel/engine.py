"""
engine.py — Cœur du programme : lit le fichier de log, parse chaque ligne,
applique les règles de détection, et récupère les alertes produites.

C'est le pont entre parser.py (qui transforme une ligne en AuthEvent)
et rules.py (qui décide si un AuthEvent est suspect).
"""

import time
from typing import Optional

from authsentinel.parser import parse_line
from authsentinel.rules import (
    Alert,
    Rule,
    BruteForceRule,
    NewIPRule,
    UnusualHourRule,
    NewUserRule,
    SuFailedRule,
)


class AuthSentinelEngine:
    """
    Moteur principal d'AuthSentinel.

    Trois façons de l'utiliser :
    - process_line(line)   : analyse UNE ligne brute, retourne ses alertes
    - process_file()       : mode one-shot, lit tout le fichier existant
    - watch()              : mode temps réel (tail -f maison), alertes au fil de l'eau
    """

    def __init__(self, log_path: str = "/var/log/auth.log",
                 rules: Optional[list[Rule]] = None):
        self.log_path = log_path

        # Si aucune règle n'est fournie, on instancie les 5 règles standard.
        # Sinon, on utilise celles passées en paramètre (utile pour les tests).
        if rules is None:
            rules = [
                BruteForceRule(),
                NewIPRule(),
                UnusualHourRule(),
                NewUserRule(),
                SuFailedRule(),
            ]
        self.rules = rules

    def process_line(self, line: str) -> list[Alert]:
        """
        Traite UNE ligne brute du log :
        1. parse_line() -> AuthEvent (ou None si bruit / ligne inconnue)
        2. passe l'event à chaque règle
        3. retourne la liste des alertes produites (0 à 5, une par règle max)
        """
        event = parse_line(line)
        if event is None:
            return []  # bruit ou ligne malformée : rien à analyser

        alerts: list[Alert] = []
        for rule in self.rules:
            alert = rule.check(event)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def process_file(self) -> list[Alert]:
        """
        Mode one-shot : lit tout le fichier existant ligne par ligne
        et retourne la liste complète des alertes trouvées.
        """
        alerts: list[Alert] = []
        with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                alerts.extend(self.process_line(line))
        return alerts

    def watch(self, poll_interval: float = 1.0):
        """
        Mode temps réel (équivalent de `tail -f`), sous forme de générateur :
        à chaque fois que main.py demande "l'alerte suivante", on lit les
        nouvelles lignes apparues dans le fichier et on yield les alertes.

        - On démarre à la FIN du fichier : le watch ne regarde que le futur
          (choix validé : pas de rejeu de l'historique au démarrage).
        - Les fragments de ligne incomplète (rsyslog écrit parfois une ligne
          en 2 morceaux) sont mis en attente jusqu'au \n final.

        La robustesse fine (rotation de logs, permissions...) viendra au
        Jour 1.9.
        """
        with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
            # seek(0, 2) : se placer à la fin du fichier
            # (0 = offset, 2 = origine "fin du fichier")
            f.seek(0, 2)

            # Morceau de ligne reçu sans \n final : on attend la suite
            incomplete = ""

            while True:
                chunk = f.read()

                if not chunk:
                    # Rien de nouveau : on attend avant de revérifier
                    time.sleep(poll_interval)
                    continue

                data = incomplete + chunk
                # split("\n") découpe ; le dernier élément est soit ""
                # (ligne complète -> rien en attente), soit le fragment
                # incomplet qu'on garde pour le prochain tour
                lines = data.split("\n")
                incomplete = lines.pop()

                for line in lines:
                    for alert in self.process_line(line):
                        yield alert
