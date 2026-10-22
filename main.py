"""
main.py — Point d'entrée CLI d'AuthSentinel.

Affiche en temps réel les alertes produites par le moteur (engine.watch)
avec un code couleur par sévérité :
- CRITICAL : rouge
- HIGH     : jaune (l'orange n'existe pas en ANSI standard)
- MEDIUM   : cyan
- LOW      : blanc

Usage :
    python main.py                     # surveille /var/log/auth.log
    python main.py --file autre.log    # surveille un autre fichier
    python main.py --poll 2            # vérifie toutes les 2 secondes
"""

import argparse
import sys

from authsentinel.engine import AuthSentinelEngine
from authsentinel.rules import Alert

# --- Couleurs ANSI (séquences spéciales interprétées par le terminal) ---
RESET = "\033[0m"
RED = "\033[91m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
WHITE = "\033[37m"

SEVERITY_COLORS = {
    "CRITICAL": RED,
    "HIGH": YELLOW,
    "MEDIUM": CYAN,
    "LOW": WHITE,
}


def formater_alerte(alert: Alert) -> str:
    """
    Transforme une Alert en texte lisible AVEC code couleur, sur 2 lignes :
        [2026-08-05 21:12:53] CRITICAL [BruteForce SSH]
           5 tentatives de connexion echouees depuis 1.2.3.4 en moins de 60s

    Fonction pure (aucun print) : facile à tester avec pytest.
    """
    color = SEVERITY_COLORS.get(alert.severity, "")
    ts = alert.timestamp.strftime("%Y-%m-%d %H:%M:%S")
    return (
        f"{color}[{ts}] {alert.severity} [{alert.rule_name}]{RESET}\n"
        f"{color}   {alert.message}{RESET}"
    )


def afficher_alerte(alert: Alert) -> None:
    """Affiche une alerte colorée dans le terminal."""
    print(formater_alerte(alert))


def main():
    parser = argparse.ArgumentParser(
        description="AuthSentinel — IDS temps réel sur les logs d'authentification Linux"
    )
    parser.add_argument(
        "--file", default="/var/log/auth.log",
        help="chemin du fichier de log à surveiller (défaut: /var/log/auth.log)"
    )
    parser.add_argument(
        "--poll", type=float, default=1.0,
        help="intervalle de vérification en secondes (défaut: 1.0)"
    )
    args = parser.parse_args()

    engine = AuthSentinelEngine(log_path=args.file)

    print(f"AuthSentinel — surveillance de {args.file} ({len(engine.rules)} règles actives)")
    print("Ctrl+C pour arrêter\n")

    try:
        for alert in engine.watch(poll_interval=args.poll):
            afficher_alerte(alert)
    except KeyboardInterrupt:
        # Ctrl+C : arrêt normal, pas une erreur -> on quitte proprement
        print("\nArrêt d'AuthSentinel. À bientôt.")
    except PermissionError:
        print(f"Erreur : permission refusée sur {args.file}.")
        print("Relance avec sudo : sudo venv/bin/python main.py")
        sys.exit(1)
    except FileNotFoundError:
        print(f"Erreur : fichier introuvable : {args.file}")
        sys.exit(1)


if __name__ == "__main__":
    main()
