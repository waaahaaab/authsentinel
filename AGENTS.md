# AGENTS.md — Contexte pour assistants IA (opencode, Claude, ...)

## Projet
AuthSentinel — IDS temps réel CLI sur /var/log/auth.log.
Ubuntu 26.04, Python 3.14 + venv, dépendance unique : pytest.
Pas de FastAPI / Streamlit / Docker avant les phases 2-4.
État courant du projet : SESSION_STATE.md (local, jamais commité).



## Conventions
- Commits : `Jour X.Y: description en français, sans accents`
- Commentaires de code en français, niveau débutant (pas de jargon non expliqué)
- Messages d'Alert sans accents (cohérence terminal)
- Workflow : plan → validation utilisateur → code → pytest → push PAR l'utilisateur
- Ne jamais commit/push sans validation explicite
- Tests : `source venv/bin/activate && python3 -m pytest tests/ -v`
- Seuils validés : SuFailed 3/60s, BruteForce 5/60s, Z-score 2.5