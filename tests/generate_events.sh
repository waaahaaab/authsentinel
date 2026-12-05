#!/bin/bash
# generate_events.sh — Déclenche les 5 règles d'AuthSentinel pour vérification.
#
# Usage :
#   Terminal 1 : python main.py --file data/test.log    (mode synthetic)
#            ou : python main.py                         (mode real)
#   Terminal 2 : tests/generate_events.sh synthetic|real

set -euo pipefail   # arrêt à la 1re erreur ; variable non définie = erreur

MODE="${1:-synthetic}"

# Timestamp au format auth.log : ISO 8601 + microsecondes + timezone (%:z = +01:00)
now() { date "+%Y-%m-%dT%H:%M:%S.%6N%:z"; }

injecter() {
    # --- 1. BruteForce : 5 echecs SSH meme IP -> CRITICAL au 5e ---
    for port in 40001 40002 40003 40004 40005; do
        echo "$(now) WAHAB sshd-session[111]: Failed password for toto from 203.0.113.66 port $port ssh2" >> data/test.log
        sleep 0.2
    done

    # --- 2. New IP : 1re connexion reussie depuis IP inconnue -> MEDIUM ---
    echo "$(now) WAHAB sshd-session[112]: Accepted password for toto from 198.51.100.7 port 41001 ssh2" >> data/test.log

    # --- 3. Unusual Hour : warm-up heures serrees puis 03h00 -> HIGH ---
    # La ligne New IP alimente aussi la baseline (5 warm-up au total,
    # le 6e accepted est le premier juge par le Z-score, cf. min_samples=5).
    # NB : si tu lances le script entre 02h et 04h, le Z-score tombe sous 2.5.
    for min in 55 56 57 58; do
        echo "$(date "+%Y-%m-%dT13:$min:00.000000%:z") WAHAB sshd-session[112]: Accepted password for toto from 198.51.100.7 port 41001 ssh2" >> data/test.log
    done
    echo "$(date "+%Y-%m-%dT03:00:00.000000%:z") WAHAB sshd-session[112]: Accepted password for toto from 198.51.100.7 port 41001 ssh2" >> data/test.log

    # --- 4. New User : creation de compte -> HIGH immediat ---
    echo "$(now) WAHAB useradd[222]: new user: name=hacker, UID=1002, GID=1002, home=/home/hacker, shell=/bin/bash" >> data/test.log

    # --- 5. Failed SU : 3 echecs su meme user -> MEDIUM au 3e ---
    for i in 1 2 3; do
        echo "$(now) WAHAB su[333]: FAILED SU (to root) toto on pts/0" >> data/test.log
        sleep 0.2
    done
}

synthetic() {
    mkdir -p data
    : > data/test.log   # fichier vide : le watcher (qui demarre a la fin) ne rejoue rien
    echo "Terminal 1 : python main.py --file data/test.log"
    read -rp "Quand le banner du watcher est affiche, appuie sur Entree ici..."
    injecter
    echo ""
    echo "=== Termine. 5 alertes attendues : ==="
    echo "  CRITICAL BruteForce SSH | MEDIUM New IP | HIGH Unusual Hour"
    echo "  HIGH New User           | MEDIUM Failed SU"
}

real() {
    echo "=== 1/2 BruteForce reel : 6 connexions SSH ratees (fauxuser@localhost) ==="

    # Garde-fou : auth.log doit etre au format ISO 8601 attendu par le parser.
    # Autre machine / autre config rsyslog (format syslog classique "Nov 24 ...")
    # -> le parser ne matcherait pas, et on croirait a un bug alors que c'est
    # le timestamp. Mieux vaut s'arreter avec un message clair.
    if ! tail -n 1 /var/log/auth.log | grep -qE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T'; then
        echo "ATTENTION : auth.log n'est pas au format ISO 8601 — vérifie la config rsyslog." >&2
        exit 1
    fi

    for i in $(seq 1 6); do
        # SSH_ASKPASS : force ssh à utiliser /bin/echo comme "demandeur de
        # mot de passe" (il renvoie une chaîne vide). SANS ce contournement,
        # BatchMode=yes coupe la connexion AVANT toute tentative de mot de
        # passe : sshd ne loggue que "Invalid user" / "Connection closed
        # [preauth]", et le parser n'a aucun "Failed password" à matcher
        # (démo du 05/12 : 12 tentatives, 0 alerte).
        # AVEC ce contournement : vraie tentative de mot de passe ->
        # "Failed password for invalid user" -> BruteForce.
        SSH_ASKPASS=/bin/echo SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
            ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no \
            -o PubkeyAuthentication=no fauxuser@localhost < /dev/null || true
        sleep 0.5
    done
    echo "=== 2/2 New User reel : sudo useradd testuser789 ==="
    sudo useradd testuser789 && echo "Compte cree. Nettoyage prevu : sudo userdel testuser789"
    echo "=== Termine. Verifie le terminal du watcher. ==="
}

case "$MODE" in
    synthetic) synthetic ;;
    real)      real ;;
    *) echo "Usage : $0 [synthetic|real]" >&2; exit 1 ;;
esac