# TelcoShield
Prévention des pannes et menaces réseau, de la 1G à la 6G. Created by Sabir MGALLES.

## Lancer
Windows avec Python 3 : double-clic sur TelcoShield.vbs. Linux/Mac : sh lancer_telcoshield.sh
Adresse : http://127.0.0.1:8765. Le premier compte créé est administrateur.

## Structure
- backend/app.py : serveur, API, authentification, calcul du risque, base SQLite (telcoshield.db, créée au premier lancement)
- backend/data : scénarios de test en CSV
- frontend : interface (index.html), carte MapLibre, contours des pays, données Edge Threat (securite.html)
- tests/test_api.py : test de l'API
- docs : rapport, vidéo, captures

## API
GET /api/me, /api/etat?h=24, /api/journal
POST /api/compte, /api/login, /api/logout, /api/site, /api/import, /api/scenario, /api/simuler, /api/panne, /api/quitter

## Limites
Données et coûts fictifs, formule de risque à règles (non entraînée), usage local.
