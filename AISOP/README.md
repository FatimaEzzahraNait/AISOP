# AISOP — AI Security Operations Platform

Plateforme locale augmentée par l'intelligence artificielle pour la détection
précoce des fraudes par identifiants compromis dans une agence bancaire.

## Architecture

- **Backend** : FastAPI (API REST exposant les alertes, scores ML, résultats Threat Intel)
- **Client** : Streamlit (consomme l'API, affiche le tableau de bord)
- **Données ML** : fichiers Parquet (`data/processed/`)
- **État applicatif** : SQLite (`database/aisop.db`) — alertes et leur statut
- **SIEM** : Wazuh (collecte des événements de sécurité)

## Structure du dépôt

```
aisop/
├── data/{raw,processed}   # données (jamais committées)
├── src/
│   ├── collecte/          # ingestion des événements Wazuh
│   ├── ml/                # modèles de détection (Isolation Forest, LOF, XGBoost)
│   ├── threat_intel/      # intégration OTX, abuse.ch
│   ├── api/               # backend FastAPI
│   └── dashboard/         # client Streamlit
├── database/               # SQLite (alertes)
├── tests/                  # tests unitaires (pytest)
└── docs/                    # documentation du projet
```

## Installation

```bash
python3 -m venv aisop-env
source aisop-env/bin/activate
pip install -r requirements.txt
cp .env.example .env   # puis éditer .env avec tes vraies clés
```

## Lancer le backend (FastAPI)

```bash
uvicorn src.api.main:app --reload
```

## Lancer le dashboard (Streamlit)

```bash
streamlit run src/dashboard/app.py
```

## Auteure

Fatima — Stage PFE, IACS, ENSA Béni Mellal
