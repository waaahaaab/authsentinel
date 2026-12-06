# AuthSentinel

![Python](https://img.shields.io/badge/python-3.14-blue)
![Tests](https://img.shields.io/badge/tests-45%20passed-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

IDS (détection d'intrusion) temps réel sur `/var/log/auth.log` Linux, en ligne de commande.
Python 3.14, stdlib uniquement — aucune dépendance à l'exécution (pytest sert uniquement aux tests).

Détecte les attaques par force brute SSH, les connexions depuis des IPs inconnues, les
connexions à des heures inhabituelles (baseline statistique Z-score), les créations de
comptes suspects et les tentatives répétées de `su` échouées.

## Détections — 5 règles

| Règle | Sévérité | Déclenchement |
|---|---|---|
| BruteForce SSH | CRITICAL | 5 échecs SSH depuis la même IP en 60 s (fenêtre glissante) |
| New IP | MEDIUM | Connexion SSH réussie depuis une IP jamais vue depuis le démarrage |
| Unusual Hour | HIGH | Connexion réussie à une heure inhabituelle (Z-score > 2.5, warm-up : 5 connexions) |
| New User | HIGH | Toute création de compte (`useradd`) — alerte immédiate |
| Failed SU | MEDIUM | 3 échecs `su` par le même utilisateur en 60 s |

## Installation

git clone https://github.com/waaahaaab/authsentinel.git
cd authsentinel
python3 -m venv venv
source venv/bin/activate
pip install pytest

## Usage

python main.py                        # surveille /var/log/auth.log (groupe adm requis, sinon sudo)
python main.py --file autre.log       # surveille un autre fichier
python main.py --poll 2               # intervalle de vérification (s)

Démos (générateur d'événements) :

tests/generate_events.sh synthetic    # 5 alertes garanties sur un faux log
                                      # (T1 : python main.py --file data/test.log)
tests/generate_events.sh real         # BruteForce + New User RÉELS sur auth.log

Note : le watch démarre à la FIN du fichier (comportement tail -f) — les événements
anciens ne sont pas rejoués.

## Architecture

authsentinel/
├── authsentinel/
│   ├── parser.py     # ligne brute auth.log -> AuthEvent (7 types d'événements, ISO 8601)
│   ├── rules.py      # 5 règles de détection -> Alert (fenêtre glissante, Z-score)
│   └── engine.py     # AuthSentinelEngine : parse, applique les règles, watch temps réel
├── tests/            # 45 tests pytest + generate_events.sh (générateur de démo)
├── main.py           # CLI : affichage coloré ANSI par sévérité, Ctrl+C propre
└── notes/patterns.md # formats de lignes auth.log documentés avec exemples réels

## Limitations connues / Roadmap v0.2

- Les scans SSH qui ferment la connexion avant toute authentification
  ("Invalid user" sans "Failed password") ne sont pas comptés — Option B :
  parser "Invalid user" + BruteForceRule sur les deux types d'événements
- Rotation de auth.log (logrotate) non gérée en mode watch (le watcher suit
  l'ancien inode)
- Pas de cooldown BruteForce : une alerte à chaque tentative au-delà du seuil
- Persistance SQLite (historique des alertes, CLI show/stats) — Phase 2

## Licence

MIT — voir [LICENSE](LICENSE).