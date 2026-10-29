import os
import pandas as pd
from fastapi import FastAPI, Depends, Query
from sqlalchemy.orm import Session
from typing import Optional, List

from src.database.connection import get_db
from src.database.models import Log, Prediction, Alerte
from src.database.models_wazuh import WazuhAlerte
from src.database.models_threat_intel import ThreatIntelIP
from src.api.schemas import LogOut, PredictionOut, AlerteOut, StatsOut, WazuhAlerteOut, ThreatIntelOut, ShapImportanceOut

app = FastAPI(title="AISOP API", version="0.1.0")


@app.get("/health")
def health_check():
    """Vérifie que l'API est démarrée et répond correctement."""
    return {"status": "ok", "service": "AISOP API"}


@app.get("/logs", response_model=List[LogOut])
def get_logs(limit: int = 50, db: Session = Depends(get_db)):
    """Retourne les logs les plus récents."""
    return db.query(Log).order_by(Log.timestamp.desc()).limit(limit).all()


@app.get("/predictions", response_model=List[PredictionOut])
def get_predictions(limit: int = 50, db: Session = Depends(get_db)):
    """Retourne les prédictions les plus récentes."""
    return db.query(Prediction).order_by(Prediction.timestamp.desc()).limit(limit).all()


@app.get("/alertes", response_model=List[AlerteOut])
def get_alertes(statut: Optional[str] = Query(None), db: Session = Depends(get_db)):
    """Retourne les alertes, avec filtre optionnel par statut (nouvelle/traitée/ignorée)."""
    query = db.query(Alerte)
    if statut:
        query = query.filter(Alerte.statut == statut)
    return query.order_by(Alerte.timestamp.desc()).all()


@app.get("/stats", response_model=StatsOut)
def get_stats(db: Session = Depends(get_db)):
    """Retourne des statistiques agrégées pour le dashboard."""
    from sqlalchemy import func

    total_logs = db.query(func.count(Log.id)).scalar()
    total_predictions = db.query(func.count(Prediction.id)).scalar()
    total_alertes = db.query(func.count(Alerte.id)).scalar()

    par_type = (
        db.query(Prediction.prediction_multiclass, func.count(Alerte.id))
        .join(Alerte, Alerte.prediction_id == Prediction.id)
        .group_by(Prediction.prediction_multiclass)
        .all()
    )
    alertes_par_type = {k: v for k, v in par_type}

    par_statut = (
        db.query(Alerte.statut, func.count(Alerte.id))
        .group_by(Alerte.statut)
        .all()
    )
    alertes_par_statut = {k: v for k, v in par_statut}

    return StatsOut(
        total_logs=total_logs,
        total_predictions=total_predictions,
        total_alertes=total_alertes,
        alertes_par_type=alertes_par_type,
        alertes_par_statut=alertes_par_statut
    )


@app.get("/wazuh-alertes", response_model=List[WazuhAlerteOut])
def get_wazuh_alertes(
    limit: int = 50,
    min_level: Optional[int] = Query(None),
    db: Session = Depends(get_db)
):
    """Retourne les alertes Wazuh, avec filtre optionnel par niveau de sévérité minimum."""
    query = db.query(WazuhAlerte)
    if min_level is not None:
        query = query.filter(WazuhAlerte.rule_level >= min_level)
    return query.order_by(WazuhAlerte.timestamp.desc()).limit(limit).all()


@app.get("/threat-intel/{ip}", response_model=ThreatIntelOut)
def check_ip_reputation(ip: str, db: Session = Depends(get_db)):
    """Vérifie si une IP est connue comme malveillante (abuse.ch Feodo Tracker + AlienVault OTX)."""
    result = db.query(ThreatIntelIP).filter(ThreatIntelIP.ip == ip).first()

    otx_pulse_count = None
    otx_reputation = None
    try:
        from OTXv2 import OTXv2
        import IndicatorTypes
        otx = OTXv2(os.getenv("OTX_API_KEY"))
        otx_result = otx.get_indicator_details_full(IndicatorTypes.IPv4, ip)
        otx_pulse_count = otx_result["general"]["pulse_info"]["count"]
        otx_reputation = otx_result["general"]["reputation"]
    except Exception:
        pass

    is_malicious = bool(result) or (otx_pulse_count is not None and otx_pulse_count > 0)

    return ThreatIntelOut(
        ip=ip,
        is_malicious=is_malicious,
        malware=result.malware if result else None,
        c2_status=result.c2_status if result else None,
        source=result.source if result else None,
        otx_pulse_count=otx_pulse_count,
        otx_reputation=otx_reputation
    )


@app.get("/shap-importance", response_model=List[ShapImportanceOut])
def get_shap_importance():
    """Retourne l'importance des features selon SHAP (calculee sur un echantillon de test)."""
    df = pd.read_csv("data/processed/shap_feature_importance.csv")
    return df.to_dict(orient="records")


@app.put("/alertes/{alerte_id}/statut")
def update_alerte_statut(alerte_id: int, statut: str, db: Session = Depends(get_db)):
    """Met a jour le statut d'une alerte (nouvelle, traitee, ignoree)."""
    alerte = db.query(Alerte).filter(Alerte.id == alerte_id).first()
    if not alerte:
        return {"error": "Alerte introuvable"}
    alerte.statut = statut
    db.commit()
    return {"id": alerte_id, "statut": statut, "message": "Statut mis a jour"}


@app.get("/alertes/timeline")
def get_alertes_timeline(db: Session = Depends(get_db)):
    """Retourne le nombre d'alertes regroupees par heure."""
    from sqlalchemy import func, cast, Date
    results = (
        db.query(
            func.date_trunc('hour', Alerte.timestamp).label('heure'),
            func.count(Alerte.id).label('total')
        )
        .group_by('heure')
        .order_by('heure')
        .all()
    )
    return [{"heure": str(r.heure), "total": r.total} for r in results]


@app.get("/mitre-breakdown")
def get_mitre_breakdown(db: Session = Depends(get_db)):
    """Retourne le nombre d'alertes Wazuh par technique MITRE ATT&CK."""
    from sqlalchemy import func
    alertes = db.query(WazuhAlerte.mitre_technique).filter(WazuhAlerte.mitre_technique.isnot(None)).all()
    counts = {}
    for row in alertes:
        techniques = row[0]
        if techniques:
            for t in techniques:
                counts[t] = counts.get(t, 0) + 1
    return [{"technique": k, "total": v} for k, v in sorted(counts.items(), key=lambda x: -x[1])]


@app.get("/top-src-ips")
def get_top_src_ips(limit: int = 10, db: Session = Depends(get_db)):
    """Retourne les IP sources les plus frequentes dans les alertes Wazuh (IPv4 valides uniquement)."""
    from sqlalchemy import func
    results = (
        db.query(WazuhAlerte.src_ip, func.count(WazuhAlerte.id).label("total"))
        .filter(WazuhAlerte.src_ip.op("~")(r'^(\d{1,3}\.){3}\d{1,3}$'))
        .group_by(WazuhAlerte.src_ip)
        .order_by(func.count(WazuhAlerte.id).desc())
        .limit(limit)
        .all()
    )
    return [{"src_ip": r.src_ip, "total": r.total} for r in results]


@app.get("/ip-details/{ip}")
def get_ip_details(ip: str, db: Session = Depends(get_db)):
    """Retourne le detail des alertes Wazuh pour une IP donnee, groupees par regle."""
    from sqlalchemy import func
    results = (
        db.query(
            WazuhAlerte.rule_id,
            WazuhAlerte.rule_description,
            WazuhAlerte.rule_level,
            func.count(WazuhAlerte.id).label("total"),
            func.max(WazuhAlerte.timestamp).label("derniere_occurrence")
        )
        .filter(WazuhAlerte.src_ip == ip)
        .group_by(WazuhAlerte.rule_id, WazuhAlerte.rule_description, WazuhAlerte.rule_level)
        .order_by(func.count(WazuhAlerte.id).desc())
        .all()
    )
    return [
        {
            "rule_id": r.rule_id,
            "rule_description": r.rule_description,
            "rule_level": r.rule_level,
            "total": r.total,
            "derniere_occurrence": str(r.derniere_occurrence)
        }
        for r in results
    ]

@app.get("/risk-score/{ip}")

def get_risk_score(ip: str, db: Session = Depends(get_db)):

    """Calcule un score de risque unifie (0-100) pour une IP donnee."""

    from sqlalchemy import func

    max_level = db.query(func.max(WazuhAlerte.rule_level)).filter(WazuhAlerte.src_ip == ip).scalar() or 0

    nb_rules = db.query(func.count(func.distinct(WazuhAlerte.rule_id))).filter(WazuhAlerte.src_ip == ip).scalar() or 0

    total_alertes = db.query(func.count(WazuhAlerte.id)).filter(WazuhAlerte.src_ip == ip).scalar() or 0

    ti_result = db.query(ThreatIntelIP).filter(ThreatIntelIP.ip == ip).first()

    is_malicious = bool(ti_result)

    score_severite = min(max_level / 14 * 50, 50)

    score_diversite = min(nb_rules * 5, 25)

    score_threat_intel = 25 if is_malicious else 0

    score_total = round(score_severite + score_diversite + score_threat_intel)

    if score_total >= 70:

        niveau = "Critique"

    elif score_total >= 40:

        niveau = "Eleve"

    elif score_total >= 15:

        niveau = "Modere"

    else:

        niveau = "Faible"

    return {

        "ip": ip,

        "score": score_total,

        "niveau_risque": niveau,

        "max_severite_wazuh": max_level,

        "nb_regles_distinctes": nb_rules,

        "total_alertes": total_alertes,

        "menace_connue": is_malicious

    }

