"""
rules.py — Définit les règles de détection d'intrusion.

Chaque règle reçoit les AuthEvent produits par parser.py et décide
si elle déclenche une alerte (Alert) ou non.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from authsentinel.parser import AuthEvent


@dataclass
class Alert:
    """Représente une alerte de sécurité déclenchée par une règle."""
    severity: str       # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    rule_name: str       # ex: "BruteForce SSH"
    message: str          # description lisible de l'alerte
    timestamp: datetime   # moment de la détection
    source_event: AuthEvent  # l'événement qui a déclenché l'alerte


class Rule(ABC):
    """
    Classe abstraite : le "contrat" que toute règle de détection doit respecter.
    Une règle ne fait qu'une chose : recevoir un événement, et dire si
    ça déclenche une alerte ou non.
    """

    @abstractmethod
    def check(self, event: AuthEvent) -> Optional[Alert]:
        """
        Analyse un événement et retourne une Alert si un comportement
        suspect est détecté, sinon None.
        """
        raise NotImplementedError


class BruteForceRule(Rule):
    """
    Détecte une attaque par force brute SSH :
    déclenche une alerte si `max_attempts` échecs de connexion
    proviennent de la même IP en moins de `window_seconds` secondes.
    """

    def __init__(self, max_attempts: int = 5, window_seconds: int = 60):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        # Historique des échecs par IP : { "1.2.3.4": [timestamp1, timestamp2, ...] }
        self._failed_attempts_by_ip: dict[str, list[datetime]] = {}

    def check(self, event: AuthEvent) -> Optional[Alert]:
        # Cette règle ne s'intéresse qu'aux échecs de connexion SSH
        if event.event_type != "failed_password":
            return None

        ip = event.ip
        if ip is None:
            return None  # pas d'IP exploitable, on ignore

        # Récupère l'historique existant pour cette IP (liste vide si nouvelle IP)
        history = self._failed_attempts_by_ip.setdefault(ip, [])
        history.append(event.timestamp)

        # Nettoie l'historique : ne garde que les tentatives dans la fenêtre de temps
        cutoff = event.timestamp.timestamp() - self.window_seconds
        history[:] = [ts for ts in history if ts.timestamp() >= cutoff]

        # Vérifie si le seuil est dépassé
        if len(history) >= self.max_attempts:
            return Alert(
                severity="CRITICAL",
                rule_name="BruteForce SSH",
                message=(
                    f"{len(history)} tentatives de connexion echouees "
                    f"depuis {ip} en moins de {self.window_seconds}s"
                ),
                timestamp=event.timestamp,
                source_event=event,
            )

        return None


class NewIPRule(Rule):
    """
    Détecte une connexion SSH réussie depuis une IP jamais vue auparavant.

    On ne surveille QUE les connexions réussies (accepted_password) :
    les échecs depuis des IPs inconnues sont trop fréquents (bots, scanners)
    et généreraient un nombre ingérable de fausses alertes.
    """

    def __init__(self):
        self._known_ips: set[str] = set()

    def check(self, event: AuthEvent) -> Optional[Alert]:
        if event.event_type != "accepted_password":
            return None

        ip = event.ip
        if ip is None:
            return None

        # Première fois qu'on voit cette IP ?
        if ip not in self._known_ips:
            self._known_ips.add(ip)
            return Alert(
                severity="MEDIUM",
                rule_name="New IP",
                message=(
                    f"Connexion reussie depuis une IP jamais vue: {ip} "
                    f"(user: {event.user})"
                ),
                timestamp=event.timestamp,
                source_event=event,
            )

        return None


class UnusualHourRule(Rule):
    """
    Détecte une connexion réussie à une heure statistiquement inhabituelle,
    en comparant l'heure de connexion à la moyenne et l'écart-type des
    connexions déjà observées (Z-score).

    Un Z-score élevé signifie "cette heure est loin de la moyenne habituelle".
    Ex: si tu te connectes toujours vers 9h-18h, une connexion à 3h du matin
    aura un Z-score élevé.
    """

    def __init__(self, z_threshold: float = 2.5, min_samples: int = 5):
        self.z_threshold = z_threshold
        self.min_samples = min_samples
        # Historique des heures de connexion, en "heure decimale"
        # ex: 14h30 -> 14.5
        self._hours_history: list[float] = []

    @staticmethod
    def _to_decimal_hour(dt: datetime) -> float:
        """Convertit un datetime en heure decimale, ex: 14h30 -> 14.5"""
        return dt.hour + dt.minute / 60

    def check(self, event: AuthEvent) -> Optional[Alert]:
        if event.event_type != "accepted_password":
            return None

        current_hour = self._to_decimal_hour(event.timestamp)

        # Pas assez de données pour établir une baseline fiable :
        # on enregistre l'heure mais on ne peut pas encore juger
        if len(self._hours_history) < self.min_samples:
            self._hours_history.append(current_hour)
            return None

        # Calcul de la moyenne
        mean = sum(self._hours_history) / len(self._hours_history)

        # Calcul de l'ecart-type (mesure de dispersion autour de la moyenne)
        variance = sum((h - mean) ** 2 for h in self._hours_history) / len(self._hours_history)
        std_dev = variance ** 0.5

        # Historique enregistré APRES le calcul, pour ne pas biaiser
        # le jugement de l'evenement actuel avec lui-meme
        self._hours_history.append(current_hour)

        if std_dev == 0:
            # Toutes les connexions passees etaient exactement a la meme heure :
            # on ne peut pas diviser par zero, on considere qu'il n'y a pas
            # assez de variation pour juger
            return None

        z_score = abs(current_hour - mean) / std_dev

        if z_score > self.z_threshold:
            return Alert(
                severity="HIGH",
                rule_name="Unusual Hour",
                message=(
                    f"Connexion a une heure inhabituelle: {current_hour:.1f}h "
                    f"(moyenne habituelle: {mean:.1f}h, Z-score: {z_score:.2f})"
                ),
                timestamp=event.timestamp,
                source_event=event,
            )

        return None


class NewUserRule(Rule):
    """
    Détecte la création d'un nouveau compte utilisateur sur la machine.

    Toute création de compte est traitée comme suspecte par défaut :
    c'est une action rare et sensible, souvent utilisée par un attaquant
    pour garder une porte d'entrée (backdoor). Pas de fenêtre glissante,
    pas de baseline : chaque événement `new_user` déclenche une alerte.
    """

    def check(self, event: AuthEvent) -> Optional[Alert]:
        # Cette règle ne s'intéresse qu'aux créations de comptes
        if event.event_type != "new_user":
            return None

        return Alert(
            severity="HIGH",
            rule_name="New User",
            message=f"Nouveau compte utilisateur cree: {event.user}",
            timestamp=event.timestamp,
            source_event=event,
        )


class SuFailedRule(Rule):
    """
    Détecte les tentatives répétées de `su` échouées par le même utilisateur :
    déclenche une alerte si `max_attempts` échecs proviennent du même user
    (celui qui tente le su) en moins de `window_seconds` secondes.

    Même mécanique que BruteForceRule (fenêtre glissante), mais comptée
    par utilisateur au lieu de par IP, car un su est une action locale
    sans IP associée.
    """

    def __init__(self, max_attempts: int = 3, window_seconds: int = 60):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        # Historique des échecs par user : { "wahab": [timestamp1, timestamp2, ...] }
        self._failed_attempts_by_user: dict[str, list[datetime]] = {}

    def check(self, event: AuthEvent) -> Optional[Alert]:
        # Cette règle ne s'intéresse qu'aux échecs de su
        if event.event_type != "failed_su":
            return None

        user = event.user
        if user is None:
            return None  # pas d'utilisateur exploitable, on ignore

        # Récupère l'historique existant pour ce user (liste vide si nouveau)
        history = self._failed_attempts_by_user.setdefault(user, [])
        history.append(event.timestamp)

        # Nettoie l'historique : ne garde que les tentatives dans la fenêtre de temps
        cutoff = event.timestamp.timestamp() - self.window_seconds
        history[:] = [ts for ts in history if ts.timestamp() >= cutoff]

        # Vérifie si le seuil est dépassé
        if len(history) >= self.max_attempts:
            return Alert(
                severity="MEDIUM",
                rule_name="Failed SU",
                message=(
                    f"{len(history)} tentatives su echouees "
                    f"par {user} en moins de {self.window_seconds}s"
                ),
                timestamp=event.timestamp,
                source_event=event,
            )

        return None